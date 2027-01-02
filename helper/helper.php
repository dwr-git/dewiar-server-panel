<?php
/**
 * Dewiar Server Panel — привилегированный помощник.
 * Запускается от root через sudo. Принимает только команды из списка ниже,
 * все аргументы проверяются. Веб-часть панели сама root-прав не имеет.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}
if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    fwrite(STDERR, "Нужны права root\n");
    exit(1);
}
putenv('PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin');
putenv('HOME=/root');
// Программы системы отвечают помощнику по-английски, на каком бы языке ни была настроена система: их ответы он разбирает.
// На русской системе «apt list --upgradable» пишет «может быть обновлён с», и панель не видела ни одного обновления.
// Прежний язык запоминается: им выводится то, что человек читает как есть (run_human).
$GLOBALS['DWR_LOCALE'] = ['LANG' => getenv('LANG'), 'LC_ALL' => getenv('LC_ALL'), 'LC_MESSAGES' => getenv('LC_MESSAGES'), 'LANGUAGE' => getenv('LANGUAGE')];
putenv('LC_ALL=C.UTF-8');
putenv('LANG=C.UTF-8');
putenv('LC_MESSAGES');
putenv('LANGUAGE');
// После установки пакетов Ubuntu сама перезапускает службы, которые пользовались обновлёнными библиотеками, и среди них сеть.
// nginx в эту секунду не находит свой адрес и остаётся лежать. При установках из панели система только перечисляет такие службы.
putenv('NEEDRESTART_MODE=l');
// Время — по часам сервера: PHP без date.timezone считает по UTC и расходится с cron и журналами nginx
if ((string) get_cfg_var('date.timezone') === '') { // в php.ini пояс не задан явно
    $tzName = trim((string) @file_get_contents('/etc/timezone'));
    if ($tzName === '' && is_link('/etc/localtime') && preg_match('~zoneinfo/(.+)$~', (string) @readlink('/etc/localtime'), $tzM)) {
        $tzName = $tzM[1];
    }
    if ($tzName !== '' && preg_match('~^[A-Za-z0-9_+/-]{1,64}$~', $tzName)) {
        @date_default_timezone_set($tzName);
    }
}
require __DIR__ . '/helper_ext.php';
require __DIR__ . '/helper_widget.php';
require __DIR__ . '/helper_tools.php';
require __DIR__ . '/helper_screen.php';
require __DIR__ . '/helper_snap.php';
require __DIR__ . '/helper_checks.php';
require __DIR__ . '/helper_nodes.php';
require __DIR__ . '/helper_incidents.php';
require __DIR__ . '/helper_digest.php';
require __DIR__ . '/helper_adopt.php';
require __DIR__ . '/helper_snapauto.php';
require __DIR__ . '/helper_sandbox.php';
require __DIR__ . '/helper_guard.php';
require __DIR__ . '/helper_rules.php';
require __DIR__ . '/helper_traps.php';
require __DIR__ . '/helper_ai.php'; // чтобы клиент MySQL нашёл /root/.my.cnf

const NGINX_BIN  = 'nginx';
const ACME       = '/root/.acme.sh/acme.sh';
const ACME_HOME  = '/root/.acme.sh';
const DOMAIN_RE  = '/^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i';
const META_DIR   = '/etc/dewiar-panel/sites';
const SSL_DIR    = '/etc/dewiar-panel/ssl';
const SOCK_DIR   = '/var/lib/dewiar-sockets';
const DNS_STATE  = '/root/.acme.sh/dewiar-dns';
const CONF_BAK   = '/var/backups/dewiar-panel/configs';
const SITES_ROOT = '/var/www/dewiar';
const DNS_MANUAL = '--yes-I-know-dns-manual-mode-enough-go-ahead-please';
const SERVICE_RE = '/^(nginx|apache2|httpd|mariadb|mysql|mysqld|exim4|postfix|dovecot|proftpd|vsftpd|pure-ftpd|named|bind9|fail2ban|crowdsec|crowdsec-firewall-bouncer|cron|crond|redis-server|redis|memcached|(fp2-)?php[0-9.]*-?fpm)\.service$/';

function run(array $cmd, ?string &$out = null): int
{
    $p = @proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
    if (!is_resource($p)) {
        $out = 'Не удалось запустить: ' . $cmd[0];
        return 127;
    }
    $out = (string) stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    return proc_close($p);
}

/** То же, что run, но на языке системы: для вывода, который человек читает как есть (например, ход «apt-get update»). */
function run_human(array $cmd, ?string &$out = null): int
{
    $now = [];
    foreach ((array) ($GLOBALS['DWR_LOCALE'] ?? []) as $k => $v) {
        $now[$k] = getenv($k);
        $v === false || $v === '' ? putenv($k) : putenv("$k=$v");
    }
    $rc = run($cmd, $out);
    foreach ($now as $k => $v) {
        $v === false ? putenv($k) : putenv("$k=$v");
    }
    return $rc;
}

function fail(string $msg, int $code = 1): void
{
    echo $msg, "\n";
    exit($code);
}

/* ---------- Разбор конфигурации nginx ---------- */

function tokenize(string $s): array
{
    $t = [];
    $n = strlen($s);
    $i = 0;
    $cur = '';
    $has = false;
    $flush = function () use (&$t, &$cur, &$has) {
        if ($has) {
            $t[] = ['w', $cur];
            $cur = '';
            $has = false;
        }
    };
    while ($i < $n) {
        $c = $s[$i];
        if ($c === '#' && !$has) {
            while ($i < $n && $s[$i] !== "\n") {
                $i++;
            }
            continue;
        }
        if ($c === '"' || $c === "'") {
            $q = $c;
            $i++;
            $has = true;
            while ($i < $n && $s[$i] !== $q) {
                if ($s[$i] === '\\' && $i + 1 < $n) {
                    $i++;
                }
                $cur .= $s[$i];
                $i++;
            }
            $i++;
            continue;
        }
        if ($c === '$' && $i + 1 < $n && $s[$i + 1] === '{') {
            $has = true;
            while ($i < $n && $s[$i] !== '}') {
                $cur .= $s[$i];
                $i++;
            }
            $cur .= '}';
            $i++;
            continue;
        }
        if ($c === ' ' || $c === "\t" || $c === "\n" || $c === "\r") {
            $flush();
            $i++;
            continue;
        }
        if ($c === '{' || $c === '}' || $c === ';') {
            $flush();
            $t[] = [$c, $c];
            $i++;
            continue;
        }
        if ($c === '\\' && $i + 1 < $n) {
            $cur .= $s[$i + 1];
            $has = true;
            $i += 2;
            continue;
        }
        $cur .= $c;
        $has = true;
        $i++;
    }
    $flush();
    return $t;
}

function parse_nodes(array $t, int &$i): array
{
    $nodes = [];
    $words = [];
    $n = count($t);
    while ($i < $n) {
        $type = $t[$i][0];
        $val = $t[$i][1];
        $i++;
        if ($type === 'w') {
            $words[] = $val;
        } elseif ($type === ';') {
            if ($words) {
                $name = array_shift($words);
                $nodes[] = ['n' => $name, 'a' => $words, 'c' => null];
            }
            $words = [];
        } elseif ($type === '{') {
            $name = $words ? array_shift($words) : '';
            $args = $words;
            $words = [];
            $nodes[] = ['n' => $name, 'a' => $args, 'c' => parse_nodes($t, $i)];
        } else { // }
            return $nodes;
        }
    }
    return $nodes;
}

function find_servers(array $nodes, string $file, array &$acc): void
{
    foreach ($nodes as $node) {
        if ($node['c'] === null) {
            continue;
        }
        if ($node['n'] === 'server') {
            $acc[] = [$file, $node['c']];
        } elseif ($node['n'] !== 'stream' && $node['n'] !== 'mail') {
            find_servers($node['c'], $file, $acc);
        }
    }
}

/**
 * Группы серверов (upstream) из разобранной конфигурации nginx (после load_sites):
 * имя → ['file' => файл, 'servers' => [[адрес, параметры…], …], 'lines' => директивы блока].
 */
function ngx_upstreams(): array
{
    $out = [];
    $walk = function (array $nodes, string $file) use (&$walk, &$out): void {
        foreach ($nodes as $n) {
            if ($n['n'] === 'upstream' && $n['c'] !== null && isset($n['a'][0])) {
                $servers = [];
                $lines = [];
                foreach ($n['c'] as $c) {
                    if ($c['c'] === null) {
                        $lines[] = trim($c['n'] . ' ' . implode(' ', $c['a']));
                        if ($c['n'] === 'server' && isset($c['a'][0])) {
                            $servers[] = $c['a'];
                        }
                    }
                }
                $out[$n['a'][0]] = ['file' => $file, 'servers' => $servers, 'lines' => $lines];
            } elseif ($n['c'] !== null && $n['n'] === 'http') {
                $walk($n['c'], $file);
            }
        }
    };
    foreach ((array) ($GLOBALS['NGX'] ?? []) as $file => $nodes) {
        $walk($nodes, (string) $file);
    }
    return $out;
}

/** Свойство службы systemd. Старый systemd (до 230) не знает ключа --value: тогда берём значение из строки «Имя=значение». */
function unit_prop(string $unit, string $prop): string
{
    $rc = run(['systemctl', 'show', '-p', $prop, '--value', $unit], $out);
    $out = trim((string) $out);
    if ($rc !== 0 || strpos($out, 'unrecognized option') !== false) {
        run(['systemctl', 'show', '-p', $prop, $unit], $out);
        $out = trim((string) $out);
        $out = strpos($out, "$prop=") === 0 ? substr($out, strlen($prop) + 1) : '';
    }
    return $out;
}

/** Семейство Red Hat (CentOS, AlmaLinux, Rocky, Fedora): пакеты там ставит yum или dnf, а не apt. */
function rpm_os(): bool
{
    return is_file('/etc/redhat-release') || (bool) preg_match('/^ID(_LIKE)?=.*(rhel|fedora|centos)/mi', (string) @file_get_contents('/etc/os-release'));
}

function first_deep(array $nodes, string $name): ?string
{
    foreach ($nodes as $node) {
        if ($node['n'] === $name && $node['c'] === null && isset($node['a'][0])) {
            return $node['a'][0];
        }
        if ($node['c'] !== null) {
            $r = first_deep($node['c'], $name);
            if ($r !== null) {
                return $r;
            }
        }
    }
    return null;
}

/** Все директивы с этим именем во вложенных блоках (сами блоки верхнего уровня не смотрим): список их аргументов. */
function nested_all(array $nodes, string $name, bool $top = true): array
{
    $out = [];
    foreach ($nodes as $node) {
        if ($node['c'] !== null) {
            $out = array_merge($out, nested_all($node['c'], $name, false));
        } elseif (!$top && $node['n'] === $name) {
            $out[] = $node['a'];
        }
    }
    return $out;
}

/**
 * Куда пишется журнал посещений по одной директиве access_log: ['to' => путь | 'off' | 'other', 'fmt' => формат, 'gz' => сжат].
 * Путь с именем сайта в переменной ($host, $server_name) раскрываем по именам сайта: nginx заводит по файлу на имя.
 */
function access_log_targets(array $args, array $vars, array $names): array
{
    $p = (string) ($args[0] ?? '');
    for ($pass = 0; $pass < 3 && strpos($p, '$') !== false && $vars; $pass++) {
        $p = strtr($p, $vars);
    }
    $fmt = '';
    $gz = false;
    foreach (array_slice($args, 1) as $i => $a) {
        if (preg_match('/^gzip(=\d+)?$/', (string) $a)) {
            $gz = true;
        } elseif ($i === 0 && !preg_match('/^(buffer|flush|if)=/', (string) $a)) {
            $fmt = (string) $a;
        }
    }
    if ($p === 'off') {
        return [['to' => 'off', 'fmt' => '', 'gz' => false]];
    }
    if ($p === '' || $p[0] !== '/') {
        return [['to' => 'other', 'fmt' => $fmt, 'gz' => $gz]]; // syslog:, memory:, относительный путь
    }
    if (strpos($p, '$') === false) {
        return [['to' => $p, 'fmt' => $fmt, 'gz' => $gz]];
    }
    $out = [];
    foreach ($names as $nm) {
        if ($nm[0] === '*') {
            continue;
        }
        $q = strtr($p, ['${host}' => $nm, '${server_name}' => $nm, '${http_host}' => $nm, '$http_host' => $nm, '$server_name' => $nm, '$host' => $nm]);
        if (strpos($q, '$') === false) {
            $out[] = ['to' => $q, 'fmt' => $fmt, 'gz' => $gz];
        }
    }
    return $out ?: [['to' => 'other', 'fmt' => $fmt, 'gz' => $gz]];
}

/**
 * Общие настройки журналов nginx (уровень http): куда пишут сайты без своего журнала и какие форматы объявлены.
 * Вызывать после load_sites(): разбирает уже прочитанную конфигурацию.
 */
function nginx_http_logs(): array
{
    $targets = [];
    $formats = [];
    $seen = false;
    $walk = function (array $nodes, bool $http) use (&$walk, &$targets, &$formats, &$seen) {
        foreach ($nodes as $node) {
            if ($node['c'] !== null) {
                if ($node['n'] === 'http') {
                    $walk($node['c'], true);
                }
                continue;
            }
            if ($node['n'] === 'log_format' && isset($node['a'][1])) {
                $parts = array_values(array_filter(array_slice($node['a'], 1), function ($x) {
                    return strncmp((string) $x, 'escape=', 7) !== 0;
                }));
                $formats[(string) $node['a'][0]] = implode('', $parts);
            } elseif ($http && $node['n'] === 'access_log') {
                $seen = true;
                $targets = array_merge($targets, access_log_targets($node['a'], [], []));
            }
        }
    };
    foreach ((array) ($GLOBALS['NGX'] ?? []) as $nodes) {
        $walk($nodes, false);
    }
    if (!$seen) {
        $targets[] = ['to' => '/var/log/nginx/access.log', 'fmt' => '', 'gz' => false]; // так собран nginx в Debian и Ubuntu
    }
    return ['targets' => $targets, 'formats' => $formats];
}

/** Имена, на которые выдан сертификат (из поля subjectAltName). */
function cert_san(?array $ci): array
{
    $out = [];
    foreach (explode(',', (string) ($ci['san'] ?? '')) as $part) {
        $n = strtolower(trim((string) preg_replace('/^\s*DNS:/i', '', $part)));
        if (preg_match('/^(\*\.)?([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $n)) {
            $out[] = $n;
        }
    }
    return array_values(array_unique($out));
}

/** Файл с заданием на проверку через DNS. У общего сертификата он один на все сайты. */
function dns_state_file(array $s): string
{
    $own = DNS_STATE . '/' . $s['domain'] . '.json';
    return $s['cert'] && !is_file($own) ? DNS_STATE . '/cert-' . md5($s['cert']) . '.json' : $own;
}

/** Другие сайты, которые пользуются тем же файлом сертификата. */
function cert_sharers(array $s): array
{
    $out = [];
    if ($s['cert']) {
        foreach (load_sites(false) as $dom => $x) {
            if ($dom !== $s['domain'] && $x['cert'] === $s['cert']) {
                $out[] = $dom;
            }
        }
    }
    return $out;
}

function cert_info(?string $path): ?array
{
    if ($path === null || !is_file($path)) {
        return null;
    }
    if (function_exists('openssl_x509_parse')) {
        $x = @openssl_x509_parse((string) @file_get_contents($path));
        if (is_array($x) && isset($x['validTo_time_t'])) {
            $issuer = $x['issuer']['O'] ?? ($x['issuer']['CN'] ?? '');
            if (is_array($issuer)) {
                $issuer = implode(', ', $issuer);
            }
            $cn = $x['subject']['CN'] ?? '';
            return [
                'not_after' => (int) $x['validTo_time_t'],
                'issuer' => (string) $issuer,
                'cn' => is_array($cn) ? implode(', ', $cn) : (string) $cn,
                'san' => (string) ($x['extensions']['subjectAltName'] ?? ''),
            ];
        }
    }
    if (run(['openssl', 'x509', '-noout', '-enddate', '-issuer', '-in', $path], $out) === 0
        && preg_match('/notAfter=(.+)/', (string) $out, $m)) {
        preg_match('/issuer=(.+)/', (string) $out, $mi);
        return ['not_after' => (int) strtotime(trim($m[1])), 'issuer' => trim($mi[1] ?? ''), 'cn' => '', 'san' => ''];
    }
    return null;
}

function load_sites(bool $withCerts = true): array
{
    $rc = run([NGINX_BIN, '-T'], $dump);
    if ($dump === null || strpos($dump, '# configuration file ') === false) {
        fail("Не удалось прочитать конфигурацию nginx (код $rc):\n" . substr((string) $dump, 0, 2000));
    }
    $parts = preg_split('/^# configuration file (.+):$/m', $dump, -1, PREG_SPLIT_DELIM_CAPTURE);
    $servers = [];
    $GLOBALS['NGX_RAW'] = $dump;
    $GLOBALS['NGX'] = [];
    for ($k = 1; $k + 1 < count($parts); $k += 2) {
        $i = 0;
        $nodes = parse_nodes(tokenize($parts[$k + 1]), $i);
        $GLOBALS['NGX'][trim($parts[$k])] = $nodes;
        find_servers($nodes, trim($parts[$k]), $servers);
    }

    $sites = [];
    foreach ($servers as $srv) {
        $file = $srv[0];
        $names = [];
        $ssl = false;
        $root = null;
        $cert = null;
        $key = null;
        $listens = [];
        $vars = [];
        $alog = null;
        $elog = null;
        $alogArgs = []; // все access_log уровня server: для «Экрана»
        foreach ($srv[1] as $d) {
            if ($d['c'] !== null) {
                continue;
            }
            if ($d['n'] === 'access_log') {
                $alogArgs[] = $d['a'];
            }
            if ($d['n'] === 'server_name') {
                foreach ($d['a'] as $nm) {
                    $nm = strtolower($nm);
                    if (preg_match(DOMAIN_RE, $nm)) {
                        $names[] = $nm;
                    }
                }
            } elseif ($d['n'] === 'listen') {
                if (in_array('ssl', $d['a'], true)) {
                    $ssl = true;
                }
                $listens[] = [$d['a'][0] ?? '', in_array('ssl', $d['a'], true)];
            } elseif ($d['n'] === 'root' && isset($d['a'][0])) {
                $root = $d['a'][0];
            } elseif ($d['n'] === 'ssl_certificate' && isset($d['a'][0])) {
                $cert = $d['a'][0];
            } elseif ($d['n'] === 'ssl_certificate_key' && isset($d['a'][0])) {
                $key = $d['a'][0];
            } elseif ($d['n'] === 'set' && isset($d['a'][1]) && $d['a'][0] !== '' && $d['a'][0][0] === '$') {
                $vars[$d['a'][0]] = $d['a'][1]; // FastPanel пишет: set $root_path /var/www/...; root $root_path;
            } elseif ($d['n'] === 'access_log' && isset($d['a'][0]) && $d['a'][0] !== 'off' && $alog === null) {
                $alog = $d['a'][0];
            } elseif ($d['n'] === 'error_log' && isset($d['a'][0]) && $d['a'][0][0] === '/' && $elog === null) {
                $elog = $d['a'][0];
            }
        }
        if (!$names) {
            continue;
        }
        if ($root === null) {
            $root = first_deep($srv[1], 'root');
        }
        if ($alog === null) {
            $alog = first_deep($srv[1], 'access_log');
        }
        uksort($vars, function ($a, $b) {
            return strlen($b) <=> strlen($a);
        });
        foreach (['root', 'cert', 'key', 'alog'] as $v) {
            for ($pass = 0; $pass < 3 && $$v !== null && strpos($$v, '$') !== false && $vars; $pass++) {
                $$v = strtr($$v, $vars);
            }
        }
        if ($alog === 'off' || ($alog !== null && ($alog[0] !== '/' || strpos($alog, '$') !== false))) {
            $alog = null;
        }
        if ($elog !== null && strpos($elog, '$') !== false) {
            $elog = null;
        }
        // Куда на самом деле пишутся посещения этого блока. Директив уровня server нет — журнал общий, с уровня http.
        // Вложенные блоки (location) учитываем только когда у них свой файл: «off» для картинок — не про сайт целиком.
        $alogs = [];
        foreach ($alogArgs as $a) {
            $alogs = array_merge($alogs, access_log_targets($a, $vars, $names));
        }
        if (!$alogArgs) {
            $alogs[] = ['to' => 'inherit', 'fmt' => '', 'gz' => false];
        }
        foreach (nested_all($srv[1], 'access_log') as $a) {
            foreach (access_log_targets($a, $vars, $names) as $t) {
                if ($t['to'][0] === '/') {
                    $alogs[] = $t + ['nested' => true];
                }
            }
        }
        // Адрес приложения — тот, куда уходит главная страница (location /). Раньше стоящий location со своим портом
        // (например, /ws для WebSocket) адресом сайта не считается; первый попавшийся берём, только если в location / его нет.
        $rootProxy = null;
        foreach ($srv[1] as $node) {
            if ($node['n'] === 'location' && $node['c'] !== null && $node['a'] === ['/']) {
                $rootProxy = first_deep($node['c'], 'proxy_pass');
                break;
            }
        }
        $backend = first_deep($srv[1], 'fastcgi_pass') ?? $rootProxy ?? first_deep($srv[1], 'proxy_pass');
        $primary = $names[0];
        foreach ($names as $nm) { // основное имя — без www и без маски
            if ($nm[0] !== '*' && strpos($nm, 'www.') !== 0) {
                $primary = $nm;
                break;
            }
        }
        if (!isset($sites[$primary])) {
            $sites[$primary] = ['domain' => $primary, 'names' => [], 'ssl' => false, 'root' => null,
                'cert' => null, 'key' => null, 'backend' => null, 'files' => [], 'listens' => [], 'access_log' => null, 'error_log' => null, 'access_logs' => []];
        }
        $s = &$sites[$primary];
        $s['names'] = array_values(array_unique(array_merge($s['names'], $names)));
        $s['ssl'] = $s['ssl'] || $ssl || $cert !== null;
        $s['root'] = $s['root'] ?? $root;
        $s['cert'] = $s['cert'] ?? $cert;
        $s['key'] = $s['key'] ?? $key;
        $s['backend'] = $s['backend'] ?? $backend;
        $s['access_log'] = $s['access_log'] ?? $alog;
        $s['error_log'] = $s['error_log'] ?? $elog;
        $s['access_logs'][] = $alogs; // по списку на каждый блок server
        $s['listens'] = array_merge($s['listens'], $listens);
        if (!in_array($file, $s['files'], true)) {
            $s['files'][] = $file;
        }
        unset($s);
    }
    if ($withCerts) {
        $users = []; // файл сертификата => сайты, которые им пользуются
        foreach ($sites as $dom => $x) {
            if ($x['cert']) {
                $users[$x['cert']][] = $dom;
            }
        }
        foreach ($sites as &$s) {
            $s['cert_info'] = cert_info($s['cert']);
            $s['wildcard'] = (bool) array_filter($s['names'], function ($n) {
                return $n[0] === '*';
            });
            // Один сертификат на несколько сайтов (например, *.example.com на все поддомены): продлевается один раз для всех.
            $s['cert_names'] = cert_san($s['cert_info']);
            $s['cert_wild'] = (bool) array_filter($s['cert_names'], function ($n) {
                return $n[0] === '*';
            });
            $s['shared'] = $s['cert'] ? array_values(array_diff($users[$s['cert']], [$s['domain']])) : [];
            $s['group'] = $s['cert'] && ($s['shared'] || $s['cert_wild']) ? md5($s['cert']) : null;
            $meta = site_meta($s['domain']);
            $s['managed'] = $meta !== null;
            $s['type'] = $meta['type'] ?? null;
            $s['php_ver'] = $meta['php_ver'] ?? null;
            $st = @json_decode((string) @file_get_contents(dns_state_file($s)), true);
            $s['dns_pending'] = is_array($st) ? $st['records'] : null;
            unset($s['listens'], $s['access_log'], $s['error_log'], $s['access_logs']);
        }
        unset($s);
    }
    ksort($sites);
    return $sites;
}

/* ---------- Службы ---------- */

function list_services(): array
{
    run(['systemctl', 'list-unit-files', '--type=service', '--no-legend', '--no-pager'], $out);
    $res = [];
    foreach (explode("\n", (string) $out) as $line) {
        $cols = preg_split('/\s+/', trim($line));
        $unit = $cols[0] ?? '';
        if ($unit === '' || !preg_match(SERVICE_RE, $unit)) {
            continue;
        }
        run(['systemctl', 'is-active', $unit], $active);
        $res[] = ['unit' => $unit, 'active' => trim((string) $active), 'enabled' => $cols[1] ?? ''];
    }
    return $res;
}

function service_restart(string $unit): void
{
    if (!preg_match(SERVICE_RE, $unit)) {
        fail('Эта служба не входит в список разрешённых');
    }
    if ($unit === 'nginx.service') {
        if (run([NGINX_BIN, '-t'], $out) !== 0) {
            fail("Конфигурация nginx содержит ошибку, перезапуск отменён:\n$out");
        }
    }
    $rc = run(['systemctl', 'restart', $unit], $out);
    echo trim((string) $out), "\n";
    run(['systemctl', 'is-active', $unit], $active);
    echo "Состояние $unit: ", trim((string) $active), "\n";
    exit($rc === 0 ? 0 : 1);
}

/**
 * Остановка и запуск службы. Остановка действует до запуска или до перезагрузки сервера: автозапуск не трогаем.
 * nginx не останавливаем, пока панель открывается по домену через него: иначе человек закроет себе вход.
 */
function service_power(string $unit, string $what): void
{
    if (!preg_match(SERVICE_RE, $unit) || !in_array($what, ['stop', 'start'], true)) {
        fail('Эта служба не входит в список разрешённых');
    }
    $name = preg_replace('/\.service$/', '', $unit);
    if ($what === 'stop' && $unit === 'nginx.service' && trim((string) @file_get_contents(PANEL_DOMAIN)) !== '') {
        fail("Панель открывается по домену через nginx: остановка nginx закрыла бы вход в неё.\nЕсли остановить всё же нужно, сначала отключите домен панели в «Настройках».");
    }
    if ($what === 'start' && $unit === 'nginx.service' && run([NGINX_BIN, '-t'], $out) !== 0) {
        fail("Конфигурация nginx содержит ошибку, запуск отменён:\n$out");
    }
    $rc = run(['systemctl', $what, $unit], $out);
    echo trim((string) $out), "\n";
    run(['systemctl', 'is-active', $unit], $active);
    $active = trim((string) $active);
    if ($what === 'stop') {
        echo $active === 'active' ? "Остановить $name не удалось: служба всё ещё работает.\n" : "Служба $name остановлена. Она запустится снова по кнопке «Запустить» или при перезагрузке сервера.\n";
        exit($active === 'active' ? 1 : 0);
    }
    echo $active === 'active' ? "Служба $name запущена.\n" : "Запустить $name не удалось. Состояние: $active.\n";
    exit($active === 'active' && $rc === 0 ? 0 : 1);
}

/* ---------- SSL ---------- */

function install_cert(string $primary, string $cert, string $key): void
{
    foreach ([$cert, $key] as $f) { // сохраняем исходные файлы один раз
        if (is_file($f) && !is_file($f . '.before-dewiar')) {
            @copy($f, $f . '.before-dewiar');
            @chmod($f . '.before-dewiar', 0600);
        }
    }
    $rc = run([ACME, '--home', ACME_HOME, '--install-cert', '-d', $primary,
        '--fullchain-file', $cert, '--key-file', $key,
        '--reloadcmd', 'nginx -t && (systemctl reload nginx || service nginx reload)'], $out);
    echo $out, "\n";
    if ($rc !== 0) {
        fail('Сертификат получен, но установить его в nginx не удалось.');
    }
}

function ssl_site(string $domain): array
{
    $domain = strtolower($domain);
    if (!preg_match(DOMAIN_RE, $domain)) {
        fail('Некорректное имя домена');
    }
    if (!is_executable(ACME)) {
        fail('acme.sh, который выпускает сертификаты, не установлен. Поставьте его кнопкой: «Сервер» → «Компоненты».');
    }
    $sites = load_sites(false);
    if (!isset($sites[$domain])) {
        fail('Домен не найден в конфигурации nginx');
    }
    return $sites[$domain];
}

/**
 * Адрес, с которого этот сервер виден в интернете. За роутером или внутри WSL свой адрес сервер не знает, поэтому
 * спрашиваем снаружи. Если панель определяет его неверно (у сервера несколько адресов), впишите нужный в файл
 * /etc/dewiar-panel/public-ip. Возвращает '' если узнать не удалось.
 */
function public_ip4(): string
{
    static $ip = null;
    if ($ip !== null) {
        return $ip;
    }
    $ok = function (string $x): bool {
        return filter_var($x, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    };
    $ip = trim((string) @file_get_contents(dirname(META_DIR) . '/public-ip'));
    if ($ok($ip)) {
        return $ip;
    }
    foreach (['https://ipv4-internet.yandex.net/api/v0/ip', 'https://api.ipify.org', 'https://ifconfig.me/ip'] as $url) {
        run(['curl', '-s', '-4', '--max-time', '4', '--noproxy', '*', $url], $out);
        $ip = trim((string) $out, " \t\n\r\"");
        if ($ok($ip)) {
            return $ip;
        }
    }
    return $ip = '';
}

/** Адреса IPv4 самого сервера и признак «все они локальные»: сервер стоит за роутером. */
function lan_ip4(): array
{
    run(['hostname', '-I'], $out);
    $all = array_values(array_filter(preg_split('/\s+/', trim((string) $out)) ?: [], function ($x) {
        return filter_var($x, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && strncmp($x, '172.17.', 7) !== 0; // без моста Docker
    }));
    $public = array_filter($all, function ($x) {
        return filter_var($x, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    });
    return [$all, $all && !$public];
}

/**
 * Проверка перед обращением в Let's Encrypt: доходит ли домен до этого сервера. Кладём в каталог сайта проверочный
 * файл и забираем его по имени домена, как это сделает Let's Encrypt. Если файл не пришёл, а в DNS у домена стоит
 * не тот адрес, с которого сервер виден в интернете, выпуск бессмыслен: возвращаем объяснение, что исправить.
 * Число неудачных попыток у Let's Encrypt ограничено, поэтому зря его не дёргаем.
 * Возвращает [текст для остановки или '', подсказку на случай отказа Let's Encrypt или ''].
 */
/**
 * Каталоги, из которых nginx отдаёт адрес проверки Let's Encrypt (/.well-known/acme-challenge/) для этого сайта.
 * У сайта может быть свой location для этого адреса с отдельным root: так делает FASTPANEL (подключает общий файл,
 * который уводит проверку в свой каталог). Тогда файл, положенный в каталог сайта, наружу не отдаётся.
 * Возвращает каталоги, внутри которых nginx ищет .well-known/acme-challenge/.
 */
function acme_config_roots(string $domain): array
{
    $all = (array) ($GLOBALS['NGX'] ?? []);
    $expand = function (array $nodes) use (&$expand, $all): array { // подставляет содержимое include: в выводе nginx -T файлы идут порознь
        $out = [];
        foreach ($nodes as $n) {
            if ($n['n'] === 'include' && $n['c'] === null && isset($n['a'][0])) {
                $pat = $n['a'][0][0] === '/' ? $n['a'][0] : '/etc/nginx/' . $n['a'][0];
                foreach ($all as $file => $sub) {
                    if ($file === $pat || fnmatch($pat, (string) $file)) {
                        foreach ($expand($sub) as $x) {
                            $out[] = $x;
                        }
                    }
                }
                continue;
            }
            if ($n['c'] !== null) {
                $n['c'] = $expand($n['c']);
            }
            $out[] = $n;
        }
        return $out;
    };
    $roots = [];
    $walk = function (array $nodes) use (&$walk, &$roots, $domain, $expand): void {
        foreach ($nodes as $n) {
            if ($n['c'] === null) {
                continue;
            }
            if ($n['n'] !== 'server') {
                $walk($n['c']);
                continue;
            }
            $body = $expand($n['c']);
            $mine = false;
            $vars = [];
            foreach ($body as $d) {
                if ($d['n'] === 'server_name' && in_array($domain, array_map('strtolower', $d['a']), true)) {
                    $mine = true;
                } elseif ($d['n'] === 'set' && isset($d['a'][1])) {
                    $vars[$d['a'][0]] = $d['a'][1];
                }
            }
            if (!$mine) {
                continue;
            }
            foreach ($body as $d) {
                if ($d['n'] !== 'location' || $d['c'] === null) {
                    continue;
                }
                $path = (string) end($d['a']);
                $mod = count($d['a']) > 1 ? $d['a'][0] : '';
                if (in_array($mod, ['~', '~*'], true) || $path === '' || $path === '/' || strpos('/.well-known/acme-challenge/', rtrim($path, '/') . '/') !== 0) {
                    continue; // нужен location, под который попадает адрес проверки, кроме общего location /
                }
                foreach ($d['c'] as $x) {
                    $dir = isset($x['a'][0]) ? strtr($x['a'][0], $vars) : '';
                    if ($dir === '' || $dir[0] !== '/' || strpos($dir, '$') !== false) {
                        continue;
                    }
                    if ($x['n'] === 'root') {
                        $roots[] = rtrim($dir, '/');
                    } elseif ($x['n'] === 'alias') {
                        // alias подменяет начало адреса каталогом: файлы проверки лежат в «каталог + остаток адреса»
                        $target = rtrim(rtrim($dir, '/') . '/' . substr('/.well-known/acme-challenge/', strlen(rtrim($path, '/') . '/')), '/');
                        $tail = '/.well-known/acme-challenge';
                        if (substr($target, -strlen($tail)) === $tail) {
                            $roots[] = substr($target, 0, -strlen($tail)) ?: '/';
                        } elseif (is_dir($target)) {
                            // Каталог назван иначе. acme.sh умеет писать только в «каталог/.well-known/acme-challenge»,
                            // поэтому делаем служебный каталог со ссылкой на настоящий.
                            $link = dirname(META_DIR) . '/acme-links/' . md5($target);
                            if (!is_dir("$link/.well-known")) {
                                @mkdir("$link/.well-known", 0755, true);
                            }
                            if (!is_link("$link$tail") && !file_exists("$link$tail")) {
                                @symlink($target, "$link$tail");
                            }
                            if (is_link("$link$tail") && readlink("$link$tail") === $target) {
                                $roots[] = $link;
                            }
                        }
                    }
                }
            }
        }
    };
    foreach ($all as $nodes) {
        $walk($nodes);
    }
    return array_values(array_unique(array_filter($roots)));
}

/**
 * Каталог, в который класть проверочный файл Let's Encrypt. Обычно это каталог сайта. Если в настройках сайта адрес
 * проверки обслуживается из другого места, панель проверяет делом: кладёт файл в каждый каталог по очереди и запрашивает
 * его у своего же nginx. Подходит тот каталог, из которого файл действительно отдался.
 */
function ssl_acme_root(array $s, array $names): string
{
    $root = rtrim((string) $s['root'], '/') ?: (string) $s['root'];
    $cands = array_values(array_filter(array_unique(array_merge(acme_config_roots((string) $s['domain']), [$root])), 'strlen'));
    if (count($cands) < 2) {
        return (string) ($cands[0] ?? $s['root']);
    }
    $ip = '127.0.0.1';
    foreach ((array) ($s['listens'] ?? []) as $l) { // nginx может слушать только один адрес сервера: спрашиваем именно его
        if (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', (string) $l[0], $m) && $m[1] !== '0.0.0.0') {
            $ip = $m[1];
            break;
        }
    }
    $nm = (string) $names[0];
    foreach ($cands as $dir) {
        $sub = "$dir/.well-known/acme-challenge";
        if (!is_dir($dir) || (!is_dir($sub) && !@mkdir($sub, 0755, true))) {
            continue;
        }
        $tag = 'dewiar-' . bin2hex(random_bytes(12));
        if (@file_put_contents("$sub/$tag", $tag) === false) {
            continue;
        }
        @chmod("$sub/$tag", 0644);
        run(['curl', '-s', '-L', '-k', '--max-redirs', '3', '--max-time', '6', '--noproxy', '*', '--connect-to', "$nm:80:$ip:80", '--connect-to', "$nm:443:$ip:443",
            '-o', '-', "http://$nm/.well-known/acme-challenge/$tag"], $out);
        @unlink("$sub/$tag");
        if (strpos((string) $out, $tag) !== false) {
            if ($dir !== $root) {
                $real = is_link("$sub") ? (string) readlink("$sub") : $dir;
                echo "У этого сайта адрес проверки Let's Encrypt обслуживается не из каталога сайта, а из $real: так бывает у сайтов, созданных в FASTPANEL. Проверочный файл панель кладёт туда.\n";
            }
            return $dir;
        }
    }
    return (string) ($s['root'] !== '' ? $s['root'] : $cands[0]); // у сайта без своего каталога остаётся каталог проверки из настроек
}

function ssl_reach_check(string $root, array $names): array
{
    $dir = $root . '/.well-known/acme-challenge';
    if (!is_dir($dir) && !@mkdir($dir, 0755, true)) {
        return ['', ''];
    }
    $tag = 'dewiar-' . bin2hex(random_bytes(12));
    if (@file_put_contents("$dir/$tag", $tag) === false) {
        return ['', ''];
    }
    @chmod("$dir/$tag", 0644);
    $bad = [];
    foreach ($names as $nm) {
        run(['curl', '-s', '-L', '-k', '--max-redirs', '5', '--max-time', '8', '--noproxy', '*', '-o', '-', '-w', "\n%{http_code}", "http://$nm/.well-known/acme-challenge/$tag"], $out);
        $out = (string) $out;
        if (strpos($out, $tag) === false) {
            $bad[$nm] = (int) substr(trim($out), -3);
        }
    }
    @unlink("$dir/$tag");
    if (!$bad) {
        echo "Проверка: домен доходит до этого сервера, проверочный файл получен по его имени.\n";
        return ['', ''];
    }
    $mine = public_ip4();
    [$lan, $nat] = lan_ip4();
    $wsl = stripos((string) @file_get_contents('/proc/version'), 'microsoft') !== false;
    $away = []; // имя => адреса из DNS, среди которых нет адреса этого сервера
    foreach ($bad as $nm => $code) {
        $a = array_column(@dns_get_record($nm, DNS_A) ?: [], 'ip') ?: (array) @gethostbynamel($nm);
        $a = array_values(array_filter($a, function ($x) use ($nm) {
            return $x !== $nm && filter_var($x, FILTER_VALIDATE_IP) !== false;
        }));
        if ($mine !== '' && $a && !in_array($mine, $a, true)) {
            $away[$nm] = $a;
        }
    }
    $white = ' Адрес от провайдера должен быть постоянным («белым»): если он меняется или общий на многих абонентов, сайт с домашнего интернета открываться не будет.';
    if ($wsl) { // внутри WSL адрес сервера — внутренний адрес Windows, роутеру он ни о чём не говорит
        $home = "\n• Панель работает внутри Windows (WSL). На роутере пробросьте порты 80 и 443 на этот компьютер, а в самой Windows — дальше в WSL, и разрешите их в брандмауэре Windows." . $white;
    } else {
        $home = $nat ? "\n• Сервер стоит за роутером (его адрес в локальной сети: " . implode(', ', array_slice($lan, 0, 2)) . '). На роутере пробросьте порты 80 и 443 на этот адрес.' . $white : '';
    }
    if ($away) {
        $nm = (string) array_key_first($away);
        return ["Сертификат не выпущен: домен $nm сейчас ведёт не на этот сервер.\n\n"
            . "В DNS у домена записан адрес " . implode(', ', $away[$nm]) . ", а этот сервер виден в интернете по адресу $mine. "
            . "Let's Encrypt проверяет домен по адресу из DNS, попадает на другой сервер и не находит там проверочный файл. "
            . "Панель проверила это сама и в Let's Encrypt обращаться не стала: число неудачных попыток там ограничено.\n\n"
            . "Что сделать:\n• У регистратора домена откройте настройки DNS и в записи A для " . implode(', ', array_keys($away)) . " укажите $mine." . $home
            . "\n• Изменение DNS расходится от нескольких минут до суток. После этого нажмите «Выпустить» снова.", ''];
    }
    $nm = (string) array_key_first($bad);
    return ['', "Перед выпуском панель положила в каталог сайта проверочный файл и не смогла получить его по адресу http://$nm/ "
        . ($bad[$nm] ? "(ответ {$bad[$nm]})" : '(сервер не ответил)') . '. Изнутри своей сети такой запрос иногда не проходит, даже когда снаружи всё работает, поэтому панель всё же обратилась в Let\'s Encrypt.'
        . "\nЕсли выпуск не удался, проверьте, что порты 80 и 443 этого сервера открыты из интернета." . $home];
}

/** Перевод отказа Let's Encrypt на понятный язык: что значит строка из журнала. */
function ssl_le_explain(string $log): string
{
    $map = [
        '/too many failed authorizations|rateLimited|too many certificates/i' => "Let's Encrypt временно не принимает запросы по этому домену: было слишком много попыток подряд. Подождите час и не нажимайте «Выпустить» повторно, пока не исправите причину.",
        '/likely firewall problem|Timeout during connect|Connection refused|Connection reset/i' => "Let's Encrypt не смог подключиться к серверу по порту 80: порт закрыт файрволом, не проброшен на роутере или домен ведёт на адрес, где сервера нет.",
        '/NXDOMAIN|DNS problem|no valid A records/i' => "Let's Encrypt не нашёл домен в DNS: запись A ещё не создана или не успела разойтись.",
        '/Invalid response from .*: (404|403)|unauthorized/i' => "По адресу домена ответил сервер, но проверочного файла там нет. Обычно это значит, что домен ведёт на другой сервер; реже — что настройки сайта в nginx не отдают каталог .well-known.",
    ];
    foreach ($map as $re => $text) {
        if (preg_match($re, $log)) {
            return $text;
        }
    }
    return '';
}

function ssl_issue(string $domain, bool $force): void
{
    $s = ssl_site($domain);
    $domain = $s['domain'];
    $meta = site_meta($domain);
    $enable = false;
    foreach ($s['names'] as $nm) {
        if ($nm[0] === '*') {
            fail("У сайта есть имя с маской ($nm). Такой сертификат выпускается через DNS: кнопка «Wildcard SSL» в карточке домена.");
        }
    }
    $sharers = cert_sharers($s);
    if ($sharers) { // новый сертификат на одно имя сломал бы HTTPS на остальных сайтах
        fail("Этим файлом сертификата пользуются и другие сайты (" . count($sharers) . "): " . implode(', ', array_slice($sharers, 0, 6)) . (count($sharers) > 6 ? ' и другие' : '')
            . ".\nСертификат на одно имя в этом файле сломал бы HTTPS на остальных, поэтому выпуск отменён.\nПродлите общий сертификат: блок «Общие сертификаты» вверху вкладки «SSL» в разделе «Сайты».");
    }
    if (!$s['cert'] || !$s['key']) {
        if (!$meta) {
            fail('У этого сайта в nginx не настроен SSL (нет ssl_certificate). Добавьте его в редакторе конфигурации.');
        }
        if (!is_dir(SSL_DIR)) {
            mkdir(SSL_DIR, 0700, true);
        }
        $s['cert'] = SSL_DIR . "/$domain.crt";
        $s['key'] = SSL_DIR . "/$domain.key";
        $enable = true;
    }
    if (!$s['root'] || !is_dir($s['root'])) {
        // У сайта нет каталога с файлами: он передаёт запросы приложению или только переадресует. Сертификат всё равно можно
        // выпустить, если в его настройках nginx адрес проверки Let's Encrypt обслуживается из отдельного каталога (так делает FASTPANEL).
        if (!array_filter(acme_config_roots($domain), 'is_dir')) {
            fail("У сайта $domain нет каталога с файлами: он передаёт запросы приложению или только переадресует на другой адрес.\n"
                . "В его настройках nginx нет и отдельного каталога для проверки Let's Encrypt, поэтому положить проверочный файл некуда.\n\n"
                . "Если это старая копия настроек сайта, который уже обслуживается под другим именем (например, вариант с www), отдельный сертификат ему не нужен: посмотрите срок у основного сайта.\n"
                . "Иначе нажмите «Объяснить с ИИ»: помощник покажет настройки сайта и подскажет, как добавить адрес проверки.");
        }
        $s['root'] = '';
    }
    $names = [];
    foreach ($s['names'] as $nm) {
        if (!@dns_get_record($nm, DNS_A) && !@dns_get_record($nm, DNS_AAAA) && gethostbyname($nm) === $nm) {
            echo "Пропущено $nm: имя не найдено в DNS\n";
            continue;
        }
        $names[] = $nm;
    }
    if (!$names) {
        fail('Не осталось имён для выпуска сертификата');
    }
    usort($names, function ($a, $b) use ($domain) {
        return ($a === $domain ? 0 : 1) <=> ($b === $domain ? 0 : 1);
    });
    echo 'Выпуск сертификата для: ', implode(', ', $names), "\n";

    $dnsHint = '';
    foreach ($names as $nm) {
        $dnsHint = $dnsHint !== '' ? $dnsHint : dns_precheck($nm);
    }
    if ($meta && conf_add_ipv6((string) $meta['conf'])) { // сайт создан до поддержки IPv6: иначе проверка по IPv6 не найдёт его
        echo "В настройки сайта добавлен приём подключений по IPv6.\n";
    }
    $webroot = ssl_acme_root($s, $names);
    [$stop, $reachHint] = ssl_reach_check($webroot, $names);
    $again = dirname(META_DIR) . '/ssl-again-' . md5($domain); // повторное нажатие в течение 10 минут — выпуск без этой проверки
    if ($stop !== '' && time() - (int) @filemtime($again) > 600) {
        @touch($again);
        fail($stop . "\n\nЕсли вы уверены, что домен настроен верно (например, у сервера несколько адресов), нажмите «Выпустить» ещё раз в течение 10 минут: панель обратится в Let's Encrypt без этой проверки.");
    }
    @unlink($again);
    $cmd = [ACME, '--home', ACME_HOME, '--issue', '--server', 'letsencrypt', '-w', $webroot];
    foreach ($names as $nm) {
        $cmd[] = '-d';
        $cmd[] = $nm;
    }
    if ($force) {
        $cmd[] = '--force';
    }
    $rc = run($cmd, $out);
    echo $out, "\n";
    if ($rc !== 0 && $rc !== 2) { // 2 = сертификат ещё свежий, обновление не требуется
        $why = ssl_le_explain((string) $out);
        fail('Let\'s Encrypt не выдал сертификат (код ' . $rc . ').' . ($why !== '' ? "\n\nЧто это значит: " . $why : ' Причина — в журнале выше.')
            . ($reachHint !== '' ? "\n\n" . $reachHint : '') . ($dnsHint !== '' ? "\n\n" . $dnsHint : ''));
    }
    install_cert($names[0], $s['cert'], $s['key']);
    if ($enable) {
        $meta['ssl'] = true;
        write_site($meta);
        echo "HTTPS для сайта включён, с HTTP настроено перенаправление.\n";
    }
    $ci = cert_info($s['cert']);
    if ($ci) {
        echo 'Готово. Сертификат действует до ', date('d.m.Y', $ci['not_after']), ". Автопродление включено.\n";
    }
    exit(0);
}

/* ---------- Wildcard-сертификаты: проверка через TXT-записи в DNS ---------- */

function dns_names(array $s): array
{
    $hasMask = (bool) array_filter($s['names'], function ($n) {
        return $n[0] === '*';
    });
    $san = cert_san(cert_info($s['cert']));
    if (!$hasMask && array_filter($san, function ($n) {
        return $n[0] === '*';
    })) { // маска есть в сертификате, а не в настройках сайта: перевыпускаем на те же имена
        usort($san, function ($a, $b) {
            return ($a[0] === '*' ? 1 : 0) <=> ($b[0] === '*' ? 1 : 0) ?: strlen($a) <=> strlen($b);
        });
        return $san;
    }
    $bases = [];
    foreach ($s['names'] as $nm) {
        if ($nm[0] === '*') {
            $bases[] = substr($nm, 2);
        }
    }
    $out = [];
    foreach ($bases as $b) {
        $out[] = $b;
        $out[] = '*.' . $b;
    }
    foreach ($s['names'] as $nm) {
        if ($nm[0] === '*') {
            continue;
        }
        $covered = false;
        foreach ($bases as $b) {
            $tail = '.' . $b;
            if ($nm === $b || (substr($nm, -strlen($tail)) === $tail && strpos(substr($nm, 0, -strlen($tail)), '.') === false)) {
                $covered = true;
            }
        }
        if (!$covered) {
            $out[] = $nm;
        }
    }
    $out = array_values(array_unique($out));
    $d = $s['domain'];
    usort($out, function ($a, $b) use ($d) {
        return ($a === $d ? 0 : 1) <=> ($b === $d ? 0 : 1);
    });
    return $out;
}

function ssl_dns_start(string $domain): void
{
    $s = ssl_site($domain);
    if (!$s['cert'] || !$s['key']) {
        fail('У этого сайта в nginx не настроен SSL (нет ssl_certificate).');
    }
    $names = dns_names($s);
    if (!array_filter($names, function ($n) {
        return $n[0] === '*';
    })) {
        fail('Ни в настройках сайта, ни в его сертификате нет имён с маской. Используйте обычную кнопку выпуска.');
    }
    $cmd = [ACME, '--home', ACME_HOME, '--issue', '--server', 'letsencrypt', '--dns', DNS_MANUAL, '--force'];
    foreach ($names as $nm) {
        $cmd[] = '-d';
        $cmd[] = $nm;
    }
    run($cmd, $out);
    if (!preg_match_all("/Domain: '([^']+)'.*?TXT value: '([^']+)'/s", (string) $out, $m, PREG_SET_ORDER)) {
        fail("Let's Encrypt не выдал задания для проверки:\n$out");
    }
    $records = [];
    foreach ($m as $r) {
        $records[] = ['name' => $r[1], 'value' => $r[2]];
    }
    if (!is_dir(DNS_STATE)) {
        mkdir(DNS_STATE, 0700, true);
    }
    @unlink(DNS_STATE . '/' . $s['domain'] . '.json');
    file_put_contents(DNS_STATE . '/cert-' . md5($s['cert']) . '.json', json_encode(['primary' => $names[0], 'names' => $names, 'records' => $records, 'time' => time()]));
    echo 'Сертификат будет выпущен для: ', implode(', ', $names), "\n\n";
    echo "Шаг 1 выполнен. Добавьте у регистратора домена TXT-записи:\n\n";
    foreach ($records as $r) {
        echo '  Имя:      ', $r['name'], "\n  Значение: ", $r['value'], "\n\n";
    }
    echo "Если записей с одним именем две, нужны обе одновременно.\n";
    echo "После сохранения подождите 5–30 минут и нажмите «Записи добавлены — выпустить».\n";
    exit(0);
}

function txt_values(string $name): array
{
    $vals = [];
    foreach (@dns_get_record($name, DNS_TXT) ?: [] as $r) {
        $vals[] = (string) ($r['txt'] ?? '');
    }
    $dig = which(['dig']);
    if ($dig) {
        foreach (['1.1.1.1', '8.8.8.8'] as $ns) {
            run([$dig, '+short', '+time=3', '+tries=1', 'TXT', $name, '@' . $ns], $o);
            foreach (explode("\n", (string) $o) as $line) {
                $line = trim(str_replace('"', '', $line));
                if ($line !== '' && $line[0] !== ';') {
                    $vals[] = $line;
                }
            }
        }
    }
    return array_unique($vals);
}

/** Видны ли в DNS TXT-записи, выданные на шаге 1. Ничего не меняет: для плашки «ждёт вашего шага». */
function ssl_dns_check(string $domain): array
{
    $s = ssl_site($domain);
    $st = @json_decode((string) @file_get_contents(dns_state_file($s)), true);
    if (!is_array($st)) {
        return ['pending' => false, 'records' => [], 'seen' => 0, 'total' => 0];
    }
    $recs = [];
    $seen = 0;
    foreach ($st['records'] as $r) {
        $ok = in_array($r['value'], txt_values($r['name']), true);
        $seen += $ok ? 1 : 0;
        $recs[] = ['name' => $r['name'], 'value' => $r['value'], 'seen' => $ok];
    }
    return ['pending' => true, 'records' => $recs, 'seen' => $seen, 'total' => count($recs)];
}

function ssl_dns_finish(string $domain): void
{
    $s = ssl_site($domain);
    $file = dns_state_file($s);
    $st = @json_decode((string) @file_get_contents($file), true);
    if (!is_array($st)) {
        fail('Сначала выполните шаг 1: «Wildcard SSL: получить TXT-записи».');
    }
    $missing = [];
    foreach ($st['records'] as $r) {
        if (!in_array($r['value'], txt_values($r['name']), true)) {
            $missing[] = $r;
        }
    }
    if ($missing) {
        echo "Эти TXT-записи пока не видны в DNS:\n\n";
        foreach ($missing as $r) {
            echo '  Имя:      ', $r['name'], "\n  Значение: ", $r['value'], "\n\n";
        }
        fail("Проверьте, что записи сохранены у регистратора, подождите 10–30 минут и повторите.\nЗапрос в Let's Encrypt не отправлялся, лимиты не расходуются.");
    }
    echo "TXT-записи найдены, запрашиваю сертификат…\n";
    $rc = run([ACME, '--home', ACME_HOME, '--renew', '-d', $st['primary'], DNS_MANUAL, '--force'], $out);
    echo $out, "\n";
    if ($rc !== 0) {
        fail('Let\'s Encrypt не подтвердил записи (код ' . $rc . '). Причина — в журнале выше. Если задания устарели, начните с шага 1.');
    }
    $oldHash = is_file($s['cert']) ? sha1_file($s['cert']) : '';
    $sharers = cert_sharers($s);
    install_cert($st['primary'], $s['cert'], $s['key']);
    // Сайты, у которых лежит копия того же сертификата в другом файле, обновляем тоже.
    $copies = 0;
    if ($oldHash !== '') {
        foreach (load_sites(false) as $x) {
            if ($x['cert'] && $x['key'] && $x['cert'] !== $s['cert'] && is_file($x['cert']) && sha1_file($x['cert']) === $oldHash) {
                foreach ([[$s['cert'], $x['cert']], [$s['key'], $x['key']]] as [$from, $to]) {
                    if (!is_file($to . '.before-dewiar')) {
                        @copy($to, $to . '.before-dewiar');
                        @chmod($to . '.before-dewiar', 0600);
                    }
                    copy($from, $to);
                }
                $copies++;
            }
        }
        if ($copies && run([NGINX_BIN, '-t'], $t) === 0) {
            run(['systemctl', 'reload', 'nginx'], $t);
        }
    }
    @unlink($file);
    $ci = cert_info($s['cert']);
    echo 'Готово. Сертификат действует до ', $ci ? date('d.m.Y', $ci['not_after']) : '—', ".\n";
    if ($sharers || $copies) {
        echo 'Сертификат обновлён сразу для ', count($sharers) + $copies + 1, " сайтов.\n";
    }
    echo "TXT-записи у регистратора теперь можно удалить.\n";
    echo "Важно: такой сертификат не продлевается сам. Перед окончанием срока повторите оба шага.\n";
    exit(0);
}

/* ---------- Сайты, созданные панелью ---------- */

function site_meta(string $domain): ?array
{
    $m = @json_decode((string) @file_get_contents(META_DIR . "/$domain.json"), true);
    return is_array($m) ? $m : null;
}

function nginx_test_reload(): ?string
{
    if (run([NGINX_BIN, '-t'], $out) !== 0) {
        return (string) $out;
    }
    if (run(['systemctl', 'reload', 'nginx'], $out) !== 0) {
        return (string) $out;
    }
    return null;
}

/** Сведения, нужные для создания сайта: куда класть конфиг, какие есть версии PHP. */
function site_options(): array
{
    $sites = load_sites(false);
    $files = array_keys($GLOBALS['NGX']);
    $main = $files[0] ?? '/etc/nginx/nginx.conf';
    $user = null;
    $includes = [];
    foreach ($GLOBALS['NGX'][$main] ?? [] as $n) {
        if ($n['n'] === 'user' && $n['c'] === null) {
            $user = $n['a'][0] ?? null;
        }
        if ($n['n'] === 'http' && $n['c'] !== null) {
            foreach ($n['c'] as $h) {
                if ($h['n'] === 'include' && $h['c'] === null && isset($h['a'][0])) {
                    $pat = $h['a'][0];
                    $includes[] = $pat[0] === '/' ? $pat : dirname($main) . '/' . $pat;
                }
            }
        }
    }
    $confDir = null;
    foreach ($includes as $pat) {
        if (preg_match('~^(/[^*?]+)/\*(\.conf)?$~', $pat, $m) && stripos($pat, 'fastpanel') === false
            && stripos($pat, 'modules') === false && is_dir($m[1])) {
            if ($confDir === null || substr($m[1], -7) === '/conf.d') {
                $confDir = $m[1];
            }
        }
    }
    $cnt80 = [];
    $cnt443 = [];
    foreach ($sites as $s) {
        foreach ($s['listens'] as $l) {
            if (($l[0][0] ?? '') === '[') { // адреса IPv6 добавляет ngx_listen(), основной адрес сайта — IPv4
                continue;
            }
            if ($l[1]) {
                $cnt443[$l[0]] = ($cnt443[$l[0]] ?? 0) + 1;
            } elseif (preg_match('/(^|:)80$/', $l[0])) {
                $cnt80[$l[0]] = ($cnt80[$l[0]] ?? 0) + 1;
            }
        }
    }
    arsort($cnt80);
    arsort($cnt443);
    $l80 = (string) (array_key_first($cnt80) ?? '80');
    $l443 = (string) (array_key_first($cnt443) ?? '443');
    if ($user === null || !function_exists('posix_getpwnam') || !posix_getpwnam($user)) {
        $user = (function_exists('posix_getpwnam') && posix_getpwnam('www-data')) ? 'www-data' : 'nginx';
    }
    return ['conf_dir' => $confDir, 'web_user' => $user, 'listen80' => $l80, 'listen443' => $l443,
        'php' => php_versions(), 'domains' => array_keys($sites)];
}

function php_versions(bool $fresh = false): array
{
    static $cache = null;
    if ($cache !== null && !$fresh) {
        return $cache;
    }
    run(['systemctl', 'list-unit-files', '--type=service', '--no-legend', '--no-pager'], $out);
    $res = [];
    foreach (explode("\n", (string) $out) as $line) {
        $unit = preg_split('/\s+/', trim($line))[0] ?? '';
        if (!preg_match('/^(fp2-)?php(\d)\.?(\d)-fpm\.service$/', $unit, $m)) {
            continue;
        }
        $es = unit_prop((string) $unit, 'ExecStart');
        if (!preg_match('/path=(\S+)/', (string) $es, $mb) || !is_executable($mb[1])) {
            continue;
        }
        $conf = null;
        if (preg_match('/(?:--fpm-config|-y)[ =](\S+)/', (string) $es, $mc)) {
            $conf = $mc[1];
        } else {
            run([$mb[1], '-t'], $t);
            if (preg_match('/configuration file (\S+) test/', (string) $t, $mt)) {
                $conf = $mt[1];
            }
        }
        if (!$conf || !preg_match('/^\s*include\s*=\s*(\/\S+)\/\*\.conf\s*$/m', (string) @file_get_contents($conf), $mi) || !is_dir($mi[1])) {
            continue;
        }
        // src: откуда служба. «fp2-» — сборка FASTPANEL: её пакеты не обновляются, если репозиторий FASTPANEL отключён.
        $res[] = ['ver' => $m[2] . '.' . $m[3], 'unit' => $unit, 'bin' => $mb[1], 'pool_dir' => $mi[1], 'src' => $m[1] !== '' ? 'fastpanel' : 'system'];
    }
    // Одна и та же версия может стоять дважды: из системы и от прежней панели. Это разные службы, показываем обе;
    // первой идёт системная, поэтому новые сайты и поиск по одному номеру версии попадают на неё.
    usort($res, function ($a, $b) {
        return version_compare($b['ver'], $a['ver']) ?: strcmp($b['src'], $a['src']);
    });
    return $cache = $res;
}

function gen_site_conf(array $m, ?bool $rules = null, ?bool $traps = null): string
{
    $names = $m['domain'] . ($m['www'] ? ' www.' . $m['domain'] : '');
    $log = "    access_log /var/log/nginx/dewiar-{$m['domain']}.access.log;\n    error_log /var/log/nginx/dewiar-{$m['domain']}.error.log;\n";
    $acme = "    location ^~ /.well-known/acme-challenge/ { root {$m['root']}; default_type text/plain; }\n";
    if ($m['type'] === 'php') {
        $body = "    index index.php index.html;\n    location / { try_files \$uri \$uri/ /index.php?\$args; }\n"
            . "    location ~ \\.php\$ {\n        try_files \$uri =404;\n        include fastcgi_params;\n"
            . "        fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;\n        fastcgi_pass unix:{$m['sock']};\n    }\n";
    } elseif ($m['type'] === 'proxy') {
        // Сайты-приложения, созданные с версии 0.60.0: потоковые ответы приходят по частям, работает WebSocket, длинные запросы
        // не обрываются через минуту, загрузка файлов больше 1 МБ. Прежние сайты получают это только кнопкой «Обновить настройки».
        $v2 = (int) ($m['proxy_gen'] ?? 1) >= 2;
        $body = "    location / {\n        proxy_pass {$m['proxy_url']};\n" . ($v2 ? "        proxy_http_version 1.1;\n" : '') . "        proxy_set_header Host \$host;\n"
            . "        proxy_set_header X-Real-IP \$remote_addr;\n        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;\n"
            . "        proxy_set_header X-Forwarded-Proto \$scheme;\n"
            . ($v2 ? "        proxy_set_header Upgrade \$http_upgrade;\n        proxy_set_header Connection \$dewiar_connection;\n        proxy_buffering off;\n"
                . "        proxy_read_timeout 300s;\n        proxy_send_timeout 300s;\n        client_max_body_size " . max(1, min(4096, (int) ($m['body_mb'] ?? 64))) . "m;\n" : '')
            . "    }\n";
    } else {
        $body = "    index index.html;\n    location / { try_files \$uri \$uri/ =404; }\n";
    }
    $body .= "    location ~ /\\.(?!well-known) { deny all; }\n";
    if ($traps ?? is_file(traps_ngx_file($m['domain']))) { // на сайте стоят ловушки: при пересоздании настроек они остаются
        $body = '    ' . traps_include_line($m['domain']) . "\n" . $body;
    }
    if ($rules ?? is_file(rules_ngx_file($m['domain']))) { // у сайта есть свои правила: при пересоздании настроек они остаются подключёнными
        $body = '    ' . rules_include_line($m['domain']) . "\n" . $body;
    }
    if (is_file(widget_ngx_file($m['domain']))) { // у сайта включён ИИ-виджет: сохраняем его адрес при пересоздании настроек
        $body = '    ' . widget_include_line($m['domain']) . "\n" . $body;
    }
    $head = "# Создано Dewiar Server Panel. Сайт: {$m['domain']}\n";
    if (!empty($m['upstream']['name']) && !empty($m['upstream']['lines'])) { // группа серверов приложения, перенесённая из прежних настроек сайта
        $head .= "upstream {$m['upstream']['name']} {\n    " . implode(";\n    ", (array) $m['upstream']['lines']) . ";\n}\n";
    }
    if (empty($m['ssl'])) {
        return $head . "server {\n" . ngx_listen((string) $m['listen80']) . "    server_name $names;\n    root {$m['root']};\n$log$acme$body}\n";
    }
    return $head . "server {\n" . ngx_listen((string) $m['listen80']) . "    server_name $names;\n$acme    location / { return 301 https://\$host\$request_uri; }\n}\n"
        . "server {\n" . ngx_listen((string) $m['listen443'], true) . "    server_name $names;\n    root {$m['root']};\n"
        . "    ssl_certificate " . SSL_DIR . "/{$m['domain']}.crt;\n    ssl_certificate_key " . SSL_DIR . "/{$m['domain']}.key;\n$log$body}\n";
}

/** Записывает конфиг сайта, проверяет nginx и откатывает при ошибке. */
// Отметка «nginx на этом сервере не принимает listen [::]»: ставится сама, если проверка настроек на этом споткнулась
const NO_IPV6 = '/etc/dewiar-panel/no-ipv6';

/** Внешние адреса IPv6 этого сервера (без локальных и служебных). */
function ipv6_addrs(): array
{
    static $list = null;
    if ($list !== null) {
        return $list;
    }
    $list = [];
    foreach (explode("\n", (string) @file_get_contents('/proc/net/if_inet6')) as $line) {
        $f = preg_split('/\s+/', trim($line)) ?: [];
        if (count($f) >= 6 && $f[3] === '00' && $f[5] !== 'lo' && strlen($f[0]) === 32) { // 00 = глобальная область
            $bin = @hex2bin($f[0]);
            $addr = $bin !== false ? @inet_ntop($bin) : false;
            if ($addr !== false && stripos($addr, 'fd') !== 0 && stripos($addr, 'fc') !== 0) {
                $list[] = strtolower($addr);
            }
        }
    }
    return $list = array_values(array_unique($list));
}

/**
 * Строки listen для блока server. Если у сервера есть внешний адрес IPv6, сайт слушает и по нему:
 * иначе запрос по IPv6 (например, проверка Let's Encrypt у домена с записью AAAA) попадает в чужой блок.
 */
function ngx_listen(string $listen, bool $ssl = false): string
{
    $line = '    listen ' . $listen . ($ssl ? ' ssl' : '') . ";\n";
    if (ipv6_addrs() && !is_file(NO_IPV6) && preg_match('/(\d+)$/', $listen, $m) && strpos($listen, '[') === false) {
        foreach (ipv6_listens($m[1]) as $addr) {
            $line .= '    listen ' . $addr . ($ssl ? ' ssl' : '') . ";\n";
        }
    }
    return $line;
}

/**
 * Какими адресами IPv6 слушать порт. Повторяем то, как уже настроены сайты на сервере:
 * если они слушают конкретные адреса ([2a01::1]:80) и общего [::] нет, берём те же адреса.
 * Общий [::] рядом с уже занятыми конкретными адресами nginx не смог бы открыть без перезапуска.
 */
function ipv6_listens(string $port): array
{
    static $seen = null;
    if ($seen === null) {
        $seen = [];
        foreach (load_sites(false) as $s) {
            foreach ($s['listens'] as $l) {
                if (preg_match('/^\[([0-9a-f:.]+)\]:(\d+)$/i', (string) $l[0], $m)) {
                    $seen[$m[2]][strtolower($m[1])] = ($seen[$m[2]][strtolower($m[1])] ?? 0) + 1;
                }
            }
        }
    }
    $have = $seen[$port] ?? [];
    if (!$have || isset($have['::'])) {
        return ["[::]:$port"];
    }
    arsort($have);
    return array_map(function ($a) use ($port) {
        return "[$a]:$port";
    }, array_slice(array_keys($have), 0, 4));
}

/**
 * Дописывает строки listen для IPv6 в готовый файл сайта, не трогая остального (правки владельца сохраняются).
 * Возвращает true, если файл изменён и nginx его принял; при отказе nginx файл возвращается как был.
 */
function conf_add_ipv6(string $file): bool
{
    $old = (string) @file_get_contents($file);
    if ($old === '' || !ipv6_addrs() || is_file(NO_IPV6) || strpos($old, 'listen [') !== false) {
        return false;
    }
    $new = preg_replace_callback('/^([ \t]*)listen[ \t]+(?:[0-9.]+:)?(\d+)((?:[ \t]+[a-z0-9_=]+)*)[ \t]*;[ \t]*$/m', function ($m) {
        $add = '';
        foreach (ipv6_listens($m[2]) as $addr) {
            $add .= "\n{$m[1]}listen $addr{$m[3]};";
        }
        return $m[0] . $add;
    }, $old);
    if (!is_string($new) || $new === $old) {
        return false;
    }
    file_put_contents($file, $new);
    if (nginx_test_reload() !== null) {
        file_put_contents($file, $old);
        nginx_test_reload();
        return false;
    }
    return true;
}

/**
 * Что видно в DNS по имени перед выпуском сертификата. Печатает записи A и AAAA и возвращает подсказку,
 * если запись AAAA ведёт не на этот сервер: Let's Encrypt в первую очередь идёт по IPv6.
 */
function dns_precheck(string $name): string
{
    $a = array_column(@dns_get_record($name, DNS_A) ?: [], 'ip');
    $aaaa = array_map(function ($x) {
        $bin = @inet_pton((string) $x);
        return $bin !== false ? strtolower((string) inet_ntop($bin)) : strtolower((string) $x);
    }, array_column(@dns_get_record($name, DNS_AAAA) ?: [], 'ipv6'));
    $mine = ipv6_addrs();
    if ($a || $aaaa) {
        echo "DNS $name: A → " . ($a ? implode(', ', $a) : 'нет') . '; AAAA → ' . ($aaaa ? implode(', ', $aaaa) : 'нет') . "\n";
    }
    if ($aaaa && !array_intersect($aaaa, $mine)) {
        $hint = "У домена $name есть запись AAAA (IPv6): " . implode(', ', $aaaa) . '. '
            . ($mine ? 'Адреса IPv6 этого сервера другие: ' . implode(', ', $mine) . '.' : 'У этого сервера адреса IPv6 нет.')
            . " Let's Encrypt в первую очередь проверяет домен по IPv6 и может попасть не на этот сервер.\n"
            . 'Если домен не идёт через Cloudflare или другой прокси, удалите запись AAAA у регистратора или укажите в ней адрес этого сервера.';
        echo "Внимание: $hint\n";
        return $hint;
    }
    return '';
}

function write_site(array $m): void
{
    $old = is_file($m['conf']) ? file_get_contents($m['conf']) : null;
    $site = null;
    if ($old !== null && $old !== gen_site_conf($m)) {
        // Файл сейчас будет записан заново. Если владелец правил его руками, правки не должны пропасть без следа:
        // прежний текст остаётся в истории настроек сайта, откуда его можно посмотреть и вернуть.
        $site = load_sites(false)[$m['domain']] ?? null;
        if ($site) {
            history_snap($m['domain'], $site, 'Состояние до того, как панель записала настройки заново', 'панель');
        }
    }
    if ($m['type'] === 'proxy' && (int) ($m['proxy_gen'] ?? 1) >= 2) {
        rules_map_ensure();
    }
    file_put_contents($m['conf'], gen_site_conf($m));
    $err = nginx_test_reload();
    if ($err !== null && strpos($err, '[::]') !== false && !is_file(NO_IPV6)) { // nginx не умеет IPv6: больше его не предлагаем
        @file_put_contents(NO_IPV6, date('c') . "\n" . $err);
        file_put_contents($m['conf'], gen_site_conf($m));
        $err = nginx_test_reload();
    }
    if ($err !== null) {
        if ($old === null) {
            unlink($m['conf']);
        } else {
            file_put_contents($m['conf'], $old);
        }
        fail("nginx не принял новую конфигурацию, изменения отменены:\n$err");
    }
    if (!is_dir(META_DIR)) {
        mkdir(META_DIR, 0700, true);
    }
    file_put_contents(META_DIR . "/{$m['domain']}.json", json_encode($m, JSON_UNESCAPED_SLASHES));
    if ($site) {
        history_snap($m['domain'], $site, 'Панель записала настройки сайта заново (включение HTTPS или другое своё действие)', 'панель');
    }
}

function pool_text(array $m, string $webUser): string
{
    $name = 'dewiar-' . str_replace('.', '_', $m['domain']);
    return "; Создано Dewiar Server Panel\n[$name]\nuser = {$m['user']}\ngroup = {$m['user']}\n"
        . "listen = {$m['sock']}\nlisten.owner = $webUser\nlisten.group = $webUser\nlisten.mode = 0660\n"
        . "pm = ondemand\npm.max_children = 10\npm.process_idle_timeout = 30s\n"
        // Песочница (helper_sandbox.php): PHP сайта не запускает программы и не видит общую /tmp
        . (!empty($m['sandbox']) && !empty($m['iso']) && site_tmp_ready($m)
            ? "php_admin_value[open_basedir] = {$m['home']}\nphp_admin_value[disable_functions] = " . SANDBOX_FUNCS . "\n"
            : "php_admin_value[open_basedir] = {$m['home']}:/tmp\n")
        // Своя временная папка: загрузки и временные файлы PHP не лежат в общей /tmp, где их видят соседние сайты.
        // /tmp остаётся разрешённой для программ, которые пишут туда по жёсткому пути: им ничего не ломаем.
        . (!empty($m['iso']) && site_tmp_ready($m) ? "php_admin_value[upload_tmp_dir] = {$m['home']}/tmp\nphp_admin_value[sys_temp_dir] = {$m['home']}/tmp\n"
            : "php_admin_value[upload_tmp_dir] = /tmp\n");
}

function write_pool(array $m, array $php, string $webUser): void
{
    $file = $php['pool_dir'] . "/dewiar-{$m['domain']}.conf";
    file_put_contents($file, pool_text($m, $webUser));
    if (run([$php['bin'], '-t'], $out) !== 0) {
        unlink($file);
        fail("PHP-FPM {$php['ver']} не принял настройки пула:\n$out");
    }
    run(['systemctl', 'reload', $php['unit']], $out) === 0 || run(['systemctl', 'restart', $php['unit']], $out);
}

function find_php(string $ver): array
{
    $unit = preg_match('/-fpm(\.service)?$/', $ver) ? (preg_match('/\.service$/', $ver) ? $ver : $ver . '.service') : '';
    foreach (php_versions() as $p) {
        if ($unit !== '' ? $p['unit'] === $unit : $p['ver'] === $ver) {
            return $p;
        }
    }
    fail("PHP-FPM версии $ver на сервере не найден");
}

/** Как называть службу PHP человеку: версия и откуда она. */
function php_label(array $p): string
{
    return 'PHP ' . $p['ver'] . ($p['src'] === 'fastpanel' ? ' (сборка FASTPANEL)' : '');
}

/**
 * Служба PHP, на которой сайт работает сейчас. Точный признак — в чьём каталоге лежит пул сайта: одна версия может стоять
 * на сервере дважды, и номера версии тогда мало. Если пула нет нигде, берётся служба из сведений о сайте.
 */
function site_php_inst(array $m): ?array
{
    $byVer = null;
    foreach (php_versions() as $p) {
        if (is_file($p['pool_dir'] . "/dewiar-{$m['domain']}.conf")) {
            return $p;
        }
        if (($m['php_unit'] ?? '') === $p['unit'] || ($byVer === null && empty($m['php_unit']) && $p['ver'] === ($m['php_ver'] ?? ''))) {
            $byVer = $p;
        }
    }
    return $byVer;
}

/** Модули PHP, загруженные в службу (по «php-fpm -m»), в нижнем регистре. */
function php_modules(string $bin): array
{
    run([$bin, '-m'], $o);
    $res = [];
    foreach (explode("\n", (string) $o) as $l) {
        $l = strtolower(trim($l));
        if ($l !== '' && $l[0] !== '[' && preg_match('/^[a-z0-9_ ]+$/', $l)) {
            $res[$l] = true;
        }
    }
    return array_keys($res);
}

/** Пакет системы с модулем PHP: нужен только чтобы подсказать человеку название. Модули из основного пакета не перечислены. */
function php_module_pkg(string $mod, string $ver): string
{
    $map = ['mysqli' => 'mysql', 'pdo_mysql' => 'mysql', 'mysqlnd' => 'mysql', 'pgsql' => 'pgsql', 'pdo_pgsql' => 'pgsql', 'sqlite3' => 'sqlite3', 'pdo_sqlite' => 'sqlite3',
        'dom' => 'xml', 'simplexml' => 'xml', 'xml' => 'xml', 'xmlreader' => 'xml', 'xmlwriter' => 'xml', 'xsl' => 'xml',
        'gd' => 'gd', 'curl' => 'curl', 'mbstring' => 'mbstring', 'zip' => 'zip', 'intl' => 'intl', 'bcmath' => 'bcmath', 'soap' => 'soap', 'gmp' => 'gmp',
        'imagick' => 'imagick', 'redis' => 'redis', 'memcached' => 'memcached', 'apcu' => 'apcu', 'igbinary' => 'igbinary', 'msgpack' => 'msgpack',
        'ldap' => 'ldap', 'imap' => 'imap', 'tidy' => 'tidy', 'bz2' => 'bz2', 'enchant' => 'enchant', 'snmp' => 'snmp', 'xmlrpc' => 'xmlrpc', 'zend opcache' => 'opcache'];
    return isset($map[$mod]) ? "php$ver-{$map[$mod]}" : '';
}

/**
 * Перечитывает настройки службы PHP и проверяет, что она после этого работает. PHP-FPM при перечитывании запускает себя заново
 * и, если не может открыть сокет какого-нибудь пула, завершается целиком: без проверки вместе с одним пулом легли бы все сайты службы.
 */
function php_reload_alive(array $p): bool
{
    run(['systemctl', 'reload', $p['unit']], $o) === 0 || run(['systemctl', 'restart', $p['unit']], $o);
    $alive = false;
    for ($i = 0; $i < 15; $i++) { // полторы секунды: отказ при перезапуске виден не сразу
        usleep(100000);
        $alive = run(['systemctl', 'is-active', $p['unit']], $a) === 0 && trim((string) $a) === 'active';
        if (!$alive && $i >= 4) {
            break;
        }
    }
    return $alive;
}

/** Служба PHP не пережила перечитывание: убираем пул, из-за которого это случилось, и запускаем её заново с прежними пулами. */
function php_revive(array $p, string $badPool): bool
{
    if ($badPool !== '') {
        @unlink($badPool);
    }
    run(['systemctl', 'restart', $p['unit']], $o);
    for ($i = 0; $i < 30; $i++) {
        usleep(100000);
        if (run(['systemctl', 'is-active', $p['unit']], $a) === 0 && trim((string) $a) === 'active') {
            return true;
        }
    }
    return false;
}

/**
 * Запрос к пулу PHP напрямую, минуя nginx: так новый пул проверяется раньше, чем на него попадёт хоть один посетитель.
 * Возвращает [код, размер тела, заголовок страницы] в том же виде, что adopt_probe, или null, если пул не ответил.
 */
function fcgi_probe(string $sock, array $m, bool $https): ?array
{
    $script = rtrim((string) $m['root'], '/') . '/index.php';
    if (!is_file($script)) {
        return null;
    }
    $fp = @stream_socket_client('unix://' . $sock, $en, $es, 4);
    if (!$fp) {
        return null;
    }
    stream_set_timeout($fp, 20);
    $params = ['GATEWAY_INTERFACE' => 'CGI/1.1', 'SERVER_SOFTWARE' => 'nginx', 'SERVER_PROTOCOL' => 'HTTP/1.1', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'QUERY_STRING' => '',
        'SCRIPT_NAME' => '/index.php', 'SCRIPT_FILENAME' => $script, 'DOCUMENT_ROOT' => rtrim((string) $m['root'], '/'), 'DOCUMENT_URI' => '/index.php',
        'SERVER_NAME' => (string) $m['domain'], 'HTTP_HOST' => (string) $m['domain'], 'SERVER_ADDR' => '127.0.0.1', 'SERVER_PORT' => $https ? '443' : '80', 'REMOTE_ADDR' => '127.0.0.1', 'REMOTE_PORT' => '40000',
        'HTTP_USER_AGENT' => 'DewiarPanel-PHP/1.0', 'HTTP_ACCEPT' => 'text/html', 'REDIRECT_STATUS' => '200', 'REQUEST_SCHEME' => $https ? 'https' : 'http'] + ($https ? ['HTTPS' => 'on'] : []);
    $rec = function (int $type, string $data): string {
        return pack('CCnnCC', 1, $type, 1, strlen($data), 0, 0) . $data;
    };
    $pairs = '';
    foreach ($params as $k => $v) {
        $pairs .= (strlen($k) < 128 ? chr(strlen($k)) : pack('N', strlen($k) | 0x80000000)) . (strlen($v) < 128 ? chr(strlen($v)) : pack('N', strlen($v) | 0x80000000)) . $k . $v;
    }
    fwrite($fp, $rec(1, pack('nCx5', 1, 0)) . $rec(4, $pairs) . $rec(4, '') . $rec(5, ''));
    $read = function (int $n) use ($fp): ?string {
        $buf = '';
        while (strlen($buf) < $n) {
            $chunk = fread($fp, $n - strlen($buf));
            if ($chunk === false || $chunk === '') {
                return null;
            }
            $buf .= $chunk;
        }
        return $buf;
    };
    $out = '';
    $done = false;
    while (($h = $read(8)) !== null) {
        $a = unpack('Cver/Ctype/nid/nlen/Cpad/Cres', $h);
        $data = $a['len'] > 0 ? $read($a['len']) : '';
        if ($data === null || ($a['pad'] > 0 && $read($a['pad']) === null)) {
            break;
        }
        if ($a['type'] === 6 && strlen($out) < 2097152) {
            $out .= $data;
        } elseif ($a['type'] === 3) {
            $done = true;
            break;
        }
    }
    fclose($fp);
    if (!$done) {
        return null;
    }
    [$head, $body] = array_pad(preg_split('/\r?\n\r?\n/', $out, 2), 2, '');
    $code = preg_match('/^Status:\s*(\d{3})/mi', (string) $head, $sm) ? (int) $sm[1] : 200;
    return [$code, strlen((string) $body), preg_match('~<title[^>]*>(.*?)</title>~is', (string) $body, $tm) ? trim(mb_substr(html_entity_decode(strip_tags($tm[1])), 0, 120)) : ''];
}

/**
 * Переводит сайт на другую службу PHP так, чтобы посетители этого не заметили, с проверкой и возвратом. Порядок:
 *  1) у новой службы появляется пул сайта на своём сокете; прежний пул продолжает обслуживать сайт;
 *  2) новый пул спрашивается напрямую и сравнивается с прежним: если он отвечает хуже, он убирается, сайт не затронут;
 *  3) nginx переводится на новый сокет (плавно, без обрыва запросов), сайт проверяется ещё раз обычным запросом;
 *  4) при ухудшении nginx возвращается на прежний сокет; при успехе прежний пул убирается.
 * Возвращает [удалось ли, текст для человека].
 */
function site_php_switch(array $m, array $new): array
{
    $d = (string) $m['domain'];
    $old = site_php_inst($m);
    if ($old && $old['unit'] === $new['unit']) {
        return [false, "Сайт $d уже работает на " . php_label($new) . '.'];
    }
    $note = [];
    if ($old) { // чего сайт может лишиться: модули, которые есть у прежней службы и нет у новой
        $miss = array_values(array_diff(php_modules($old['bin']), php_modules($new['bin'])));
        // «random» — часть ядра PHP с версии 8.2, отдельным модулем он не ставится: в списке он только путал бы
        $miss = array_values(array_diff($miss, version_compare($new['ver'], '8.2', '<') ? ['random'] : []));
        if ($miss) {
            $pk = array_values(array_unique(array_filter(array_map(function ($x) use ($new) {
                return $new['src'] === 'system' ? php_module_pkg($x, $new['ver']) : '';
            }, $miss))));
            $note[] = 'У ' . php_label($new) . ' нет модулей, которые есть у ' . php_label($old) . ': ' . implode(', ', $miss) . '.'
                . ($pk ? ' Пакеты системы с ними: ' . implode(' ', $pk) . '.' : '') . ' Проверяется только главная страница: если такой модуль нужен сайту на других страницах, верните прежнюю версию или поставьте пакет.';
        }
    }
    $conf = is_file((string) $m['conf']) ? (string) file_get_contents($m['conf']) : '';
    $oldPool = $old ? $old['pool_dir'] . "/dewiar-$d.conf" : '';
    if (!$old || !is_file($oldPool) || substr_count($conf, "unix:{$m['sock']};") === 0) {
        return site_php_switch_inplace($m, $new, $note); // адрес пула в настройках сайта не найден: переезд на том же сокете
    }
    $opt = site_options();
    $site = null;
    foreach (load_sites(false) as $s) {
        if (($s['domain'] ?? '') === $d) {
            $site = $s;
        }
    }
    $https = !empty($m['ssl']);
    $reload = function (array $p): void {
        run(['systemctl', 'reload', $p['unit']], $o) === 0 || run(['systemctl', 'restart', $p['unit']], $o);
    };
    $m2 = $m;
    // Адрес нового пула не должен совпасть ни с нынешним, ни с каким-либо существующим: два пула на одном адресе PHP-FPM
    // не открывает, и новая служба при перечитывании завершилась бы вместе со всеми своими сайтами.
    $tag = substr(md5($new['unit']), 0, 6);
    for ($n = 1; $n < 50; $n++) {
        $m2['sock'] = SOCK_DIR . "/$d.$tag" . ($n > 1 ? "-$n" : '') . '.sock';
        clearstatcache(true, $m2['sock']);
        if ($m2['sock'] !== $m['sock'] && !file_exists($m2['sock'])) {
            break;
        }
    }
    $newPool = $new['pool_dir'] . "/dewiar-$d.conf";
    $drop = function () use ($newPool, $new): void { // убрать новый пул: сайт остаётся на прежнем, как и был
        @unlink($newPool);
        php_reload_alive($new) || php_revive($new, $newPool);
    };
    // 1. Новый пул рядом с прежним
    file_put_contents($newPool, pool_text($m2, (string) $opt['web_user']));
    if (run([$new['bin'], '-t'], $out) !== 0) {
        unlink($newPool);
        return [false, "Сайт $d не тронут: " . php_label($new) . " не принял настройки пула.\n" . mb_substr(trim((string) $out), -400)];
    }
    run(['systemctl', 'enable', $new['unit']], $o); // служба могла быть выключена как неиспользуемая: теперь у неё будет сайт
    if (!php_reload_alive($new)) { // служба не пережила перечитывание с новым пулом: возвращаем её в работу без него
        $back = php_revive($new, $newPool);
        return [false, "Сайт $d не тронут и работает на " . php_label($old) . ".\n" . php_label($new) . ' не запустилась с пулом этого сайта. Пул убран, служба '
            . ($back ? 'запущена заново с прежними сайтами; они могли быть недоступны несколько секунд.' : $new['unit'] . ' НЕ ЗАПУСКАЕТСЯ, её сайты сейчас не работают. Причина не в этом сайте: пул убран. Откройте «Сервер» → «Службы» или спросите ИИ-помощника, почему служба не стартует.')];
    }
    $up = false;
    for ($i = 0; $i < 50 && !$up; $i++) {
        clearstatcache(true, $m2['sock']);
        $up = file_exists($m2['sock']);
        if ($i === 25 && !$up) { // перечитыванием служба пул не подхватила: запускаем её заново
            run(['systemctl', 'restart', $new['unit']], $o);
        }
        $up || usleep(100000);
    }
    if (!$up) {
        $drop();
        return [false, "Сайт $d не тронут: " . php_label($new) . ' не открыла сокет для сайта. Проверьте, что служба ' . $new['unit'] . ' запускается.'];
    }
    // 2. Новый пул напрямую, до посетителей
    $was = fcgi_probe((string) $m['sock'], $m, $https);
    $direct = '';
    if ($was !== null && $was[0] >= 200 && $was[0] < 400) {
        $now = fcgi_probe($m2['sock'], $m, $https);
        $direct = $now === null ? 'новый пул не ответил на запрос главной страницы.' : str_replace('После переключения ', '', adopt_diff($was, $now));
        if ($direct !== '') { // второй запрос: первый к только что поднятому пулу бывает неудачным
            usleep(800000);
            $now = fcgi_probe($m2['sock'], $m, $https);
            $direct = $now === null ? 'новый пул не ответил на запрос главной страницы.' : str_replace('После переключения ', '', adopt_diff($was, $now));
        }
    }
    $errLog = function () use ($d): string {
        $lf = "/var/log/nginx/dewiar-$d.error.log";
        if (!is_readable($lf)) {
            return '';
        }
        run(['tail', '-n', '2', $lf], $tl);
        return trim((string) $tl) !== '' ? "\nПоследние строки журнала ошибок сайта:\n" . mb_substr(trim(scrub((string) $tl)), 0, 700) : '';
    };
    if ($direct !== '') {
        $drop();
        return [false, "Сайт $d не тронут и работает на " . php_label($old) . ". Посетители ничего не заметили.\n"
            . 'На ' . php_label($new) . ' главная страница отвечает иначе: ' . $direct . ($note ? "\n" . implode("\n", $note) : '')];
    }
    // 3. nginx на новый сокет
    $before = $site ? adopt_probe($d, $site) : [0, 0, ''];
    file_put_contents($m['conf'], str_replace("unix:{$m['sock']};", "unix:{$m2['sock']};", $conf));
    $err = nginx_test_reload();
    if ($err !== null) {
        file_put_contents($m['conf'], $conf);
        nginx_test_reload();
        $drop();
        return [false, "Сайт $d не тронут: nginx не принял настройки с новым адресом пула.\n" . mb_substr($err, 0, 400)];
    }
    usleep(400000);
    $after = $site ? adopt_probe($d, $site) : [0, 0, ''];
    $diff = $site && $before[0] >= 200 && $before[0] < 400 ? adopt_diff($before, $after) : '';
    if ($diff !== '') {
        usleep(1500000);
        $after = adopt_probe($d, $site);
        $diff = adopt_diff($before, $after);
    }
    if ($diff !== '') { // 4. Возврат: прежний пул всё это время работал
        file_put_contents($m['conf'], $conf);
        nginx_test_reload();
        usleep(1200000); // прежние процессы nginx ещё секунду дообслуживают запросы по старым настройкам: новый пул убираем после них
        $drop();
        $back = adopt_probe($d, $site);
        return [false, "Сайт $d возвращён на " . php_label($old) . ', сейчас он отвечает кодом ' . $back[0] . ".\n"
            . 'На ' . php_label($new) . ' он отвечал иначе: ' . str_replace('После переключения ', '', $diff) . ($note ? "\n" . implode("\n", $note) : '') . $errLog()];
    }
    // Успех: прежний пул больше не нужен. Секунду ждём: прежние процессы nginx могут ещё дообслуживать запросы через него.
    usleep(1000000);
    unlink($oldPool);
    php_reload_alive($old) || php_revive($old, $oldPool);
    $m2['php_ver'] = $new['ver'];
    $m2['php_unit'] = $new['unit'];
    $m2['php_prev'] = $old['unit'];
    file_put_contents(META_DIR . "/$d.json", json_encode($m2, JSON_UNESCAPED_SLASHES));
    return [true, "Сайт $d переведён на " . php_label($new) . ' с ' . php_label($old) . '. Главная страница отвечает так же: код ' . $after[0]
        . ($after[2] !== '' ? ', «' . $after[2] . '»' : '') . '. Новый пул проверен до переключения, запросы посетителей не обрывались.' . ($note ? "\n" . implode("\n", $note) : '')];
}

/**
 * Запасной способ перевода, когда в настройках сайта не найден адрес его пула: пул переезжает на том же сокете.
 * Между остановкой прежнего пула и запуском нового сайт около секунды отвечает ошибкой 502. Проверка и возврат те же.
 */
function site_php_switch_inplace(array $m, array $new, array $note = []): array
{
    $d = (string) $m['domain'];
    $old = site_php_inst($m);
    if ($old && $old['unit'] === $new['unit']) {
        return [false, "Сайт $d уже работает на " . php_label($new) . '.'];
    }
    $opt = site_options();
    $site = null;
    foreach (load_sites(false) as $s) {
        if (($s['domain'] ?? '') === $d) {
            $site = $s;
        }
    }
    $newPool = $new['pool_dir'] . "/dewiar-$d.conf";
    $oldPool = $old ? $old['pool_dir'] . "/dewiar-$d.conf" : '';
    $oldText = $oldPool !== '' && is_file($oldPool) ? (string) file_get_contents($oldPool) : '';
    $reload = function (array $p): void {
        run(['systemctl', 'reload', $p['unit']], $o) === 0 || run(['systemctl', 'restart', $p['unit']], $o);
    };
    // 1. Новый пул принимает ли служба: проверяем, пока сайт ещё работает на прежней
    file_put_contents($newPool, pool_text($m, (string) $opt['web_user']));
    if (run([$new['bin'], '-t'], $out) !== 0) {
        unlink($newPool);
        return [false, "Сайт $d не тронут: " . php_label($new) . " не принял настройки пула.\n" . mb_substr(trim((string) $out), -400)];
    }
    unlink($newPool); // появится на шаге 3: два пула на одном сокете одновременно не держим
    // 2. Как сайт отвечает сейчас
    $before = $site ? adopt_probe($d, $site) : [0, 0, ''];
    // 3. Переключение
    if ($oldPool !== '' && is_file($oldPool)) {
        unlink($oldPool);
        $reload($old);
    }
    file_put_contents($newPool, pool_text($m, (string) $opt['web_user']));
    run(['systemctl', 'enable', $new['unit']], $o); // служба могла быть выключена как неиспользуемая: теперь у неё есть сайт
    if (!php_reload_alive($new)) { // служба не пережила перечитывание: возвращаем её и прежний пул
        $back = php_revive($new, $newPool);
        if ($old && $oldText !== '') {
            file_put_contents($oldPool, $oldText);
            php_reload_alive($old) || php_revive($old, '');
        }
        return [false, "Сайт $d возвращён на " . ($old ? php_label($old) : 'прежние настройки') . '. ' . php_label($new) . ' не запустилась с пулом этого сайта; пул убран, служба '
            . ($back ? 'запущена заново с прежними сайтами.' : $new['unit'] . ' НЕ ЗАПУСКАЕТСЯ, её сайты сейчас не работают. Причина не в этом сайте: пул убран. Откройте «Сервер» → «Службы» или спросите ИИ-помощника, почему служба не стартует.')];
    }
    $sockUp = function () use ($m): bool {
        for ($i = 0; $i < 30; $i++) {
            clearstatcache(true, $m['sock']);
            if (file_exists($m['sock'])) {
                return true;
            }
            usleep(100000);
        }
        return false;
    };
    if (!$sockUp()) { // служба не подхватила пул перечитыванием: запускаем её заново
        run(['systemctl', 'restart', $new['unit']], $o);
        $sockUp();
    }
    // 4. Проверка
    $after = $site ? adopt_probe($d, $site) : [0, 0, ''];
    $diff = $site && $before[0] >= 200 && $before[0] < 400 ? adopt_diff($before, $after) : (file_exists($m['sock']) ? '' : 'служба не открыла сокет сайта.');
    if ($diff !== '' && $site) { // одна неудача ещё не вывод: первый запрос к только что поднятому пулу бывает медленным
        usleep(1500000);
        $after = adopt_probe($d, $site);
        $diff = $before[0] >= 200 && $before[0] < 400 ? adopt_diff($before, $after) : '';
    }
    if ($diff !== '') { // 5. Возврат
        @unlink($newPool);
        $reload($new);
        if ($old && $oldText !== '') {
            file_put_contents($oldPool, $oldText);
            $reload($old);
            $sockUp();
        }
        $back = $site ? adopt_probe($d, $site) : [0, 0, ''];
        $log = '';
        foreach (["/var/log/nginx/dewiar-$d.error.log"] as $lf) {
            if (is_readable($lf)) {
                run(['tail', '-n', '3', $lf], $tl);
                $log = trim(scrub((string) $tl));
            }
        }
        return [false, "Сайт $d возвращён на " . ($old ? php_label($old) : 'прежние настройки') . ', сейчас он отвечает кодом ' . $back[0] . ".\n"
            . 'На ' . php_label($new) . ' он отвечал иначе: ' . str_replace('После переключения ', '', $diff)
            . ($note ? "\n" . implode("\n", $note) : '') . ($log !== '' ? "\nПоследние строки журнала ошибок сайта:\n$log" : '')];
    }
    $m['php_ver'] = $new['ver'];
    $m['php_unit'] = $new['unit'];
    $m['php_prev'] = $old ? $old['unit'] : '';
    file_put_contents(META_DIR . "/$d.json", json_encode($m, JSON_UNESCAPED_SLASHES));
    return [true, "Сайт $d переведён на " . php_label($new) . ($old ? ' с ' . php_label($old) : '') . '. Ответ главной страницы тот же: код ' . $after[0]
        . ($after[2] !== '' ? ', «' . $after[2] . '»' : '') . '.' . ($note ? "\n" . implode("\n", $note) : '')];
}

function site_create(): void
{
    site_create_core((array) json_decode((string) stream_get_contents(STDIN), true));
    echo "Сайт создан и работает по HTTP. Направьте домен на сервер и нажмите «Выпустить / продлить SSL» в его карточке.\n";
    exit(0);
}

/** Создаёт сайт и возвращает его описание. Используется и установщиком приложений. */
function site_create_core(array $in): array
{
    $domain = strtolower(trim((string) ($in['domain'] ?? '')));
    $type = (string) ($in['type'] ?? '');
    if (!preg_match(DOMAIN_RE, $domain) || $domain[0] === '*') {
        fail('Некорректное имя домена. Пример: example.com');
    }
    if (!in_array($type, ['static', 'php', 'proxy'], true)) {
        fail('Не выбран тип сайта');
    }
    $opt = site_options();
    if (!$opt['conf_dir']) {
        fail("В nginx.conf не найден каталог для дополнительных сайтов.\nДобавьте в блок http строку: include /etc/nginx/conf.d/*.conf; и создайте этот каталог.");
    }
    $www = !empty($in['www']);
    foreach ($opt['domains'] as $d) {
        if ($d === $domain || ($www && $d === "www.$domain")) {
            fail('Такой домен уже есть на сервере');
        }
    }
    $home = SITES_ROOT . "/$domain";
    $m = ['domain' => $domain, 'www' => $www, 'type' => $type, 'ssl' => false,
        'home' => $home, 'root' => "$home/public", 'user' => 'dw_' . substr(md5($domain), 0, 10),
        'conf' => $opt['conf_dir'] . "/dewiar-$domain.conf", 'listen80' => $opt['listen80'], 'listen443' => $opt['listen443'],
        'sock' => SOCK_DIR . "/$domain.sock", 'php_ver' => null, 'proxy_url' => null];
    if ($type === 'proxy') {
        $m['proxy_url'] = (string) ($in['proxy_url'] ?? '');
        $m['proxy_gen'] = 2;
        $m['body_mb'] = 64;
        if (!preg_match('~^https?://[a-z0-9.\-]+(:\d{1,5})?$~i', $m['proxy_url'])) {
            fail('Адрес приложения должен выглядеть так: http://127.0.0.1:3000');
        }
    }
    $php = null;
    if ($type === 'php') {
        $php = find_php((string) ($in['php_ver'] ?? ''));
        $m['php_ver'] = $php['ver'];
    }
    if (run(['id', $m['user']], $o) !== 0 && run(['useradd', '--system', '--home-dir', $home, '--shell', '/usr/sbin/nologin', $m['user']], $o) !== 0) {
        fail("Не удалось создать пользователя сайта:\n$o");
    }
    if (!is_dir($m['root'])) {
        mkdir($m['root'], 0755, true);
        file_put_contents($m['root'] . '/index.html', "<!doctype html><meta charset=\"utf-8\"><title>$domain</title><h1>$domain</h1><p>Сайт создан в Dewiar Server Panel. Загрузите файлы в каталог public.</p>\n");
    }
    run(['chown', '-R', $m['user'] . ':' . $m['user'], $home], $o);
    if ($type !== 'proxy') { // сайт, который отдаёт сам nginx, сразу отделён от соседей: каталог закрыт, временная папка своя
        $m['iso'] = 1;       // у приложения за прокси свой пользователь, которого панель не знает: его каталог не закрываем
        site_home_close($m, (string) $opt['web_user']);
    } else {
        chmod($home, 0755);
    }
    echo "Каталог сайта: {$m['root']} (владелец {$m['user']}" . (!empty($m['iso']) ? ', соседним сайтам закрыт' : '') . ")\n";
    if ($php) {
        if (!is_dir(SOCK_DIR)) {
            mkdir(SOCK_DIR, 0755, true);
        }
        write_pool($m, $php, $opt['web_user']);
        echo "PHP {$php['ver']}: создан отдельный пул для сайта\n";
    }
    write_site($m);
    echo "Конфигурация nginx: {$m['conf']}\n";
    return $m;
}

function site_php(string $domain, string $ver): void
{
    $m = site_meta(strtolower($domain));
    if (!$m || $m['type'] !== 'php') {
        fail('Смена версии PHP кнопкой доступна для PHP-сайтов, созданных в панели. Для остальных измените конфигурацию в редакторе.');
    }
    [$ok, $text] = site_php_switch($m, find_php($ver));
    echo $text, "\n";
    exit($ok ? 0 : 1);
}

/**
 * Переводит все сайты панели с одной службы PHP на другую, каждый со своей проверкой и возвратом.
 * Сайт, который на новой службе ответил хуже, остаётся на прежней; остальные переводятся.
 */
function php_move(string $from, string $to): void
{
    $src = find_php($from);
    $dst = find_php($to);
    if ($src['unit'] === $dst['unit']) {
        fail('Это одна и та же служба PHP.');
    }
    $done = $kept = 0;
    foreach (glob($src['pool_dir'] . '/dewiar-*.conf') ?: [] as $f) {
        $m = site_meta(substr(basename($f), 7, -5));
        if (!$m || $m['type'] !== 'php') {
            continue;
        }
        [$ok, $text] = site_php_switch($m, $dst);
        echo ($ok ? 'ГОТОВО  ' : 'ОСТАВЛЕН  '), $text, "\n\n";
        $ok ? $done++ : $kept++;
    }
    if (!$done && !$kept) {
        fail('У ' . php_label($src) . ' нет сайтов, созданных в панели: переводить нечего.');
    }
    $use = php_unit_use($src['unit'], $src['pool_dir']);
    echo "Переведено сайтов: $done" . ($kept ? ", оставлено на прежней версии: $kept" : '') . ".\n";
    if ($use['pools'] === 0 || ($use['pools'] === 1 && is_file($src['pool_dir'] . '/www.conf') && !$kept)) {
        echo 'У ' . php_label($src) . " больше нет сайтов панели. Её службу можно выключить: на её карточке в «Уязвимостях» появилась кнопка «Остановить и отключить».\n";
    }
    exit($kept ? 1 : 0);
}

function site_delete(string $domain): void
{
    $m = site_meta(strtolower($domain));
    if (!$m) {
        site_remove_foreign(strtolower($domain)); // сайт создан не в панели: настройки убираем в сторону, их можно вернуть
    }
    $conf = (string) @file_get_contents($m['conf']);
    @unlink($m['conf']);
    $err = nginx_test_reload();
    if ($err !== null) {
        file_put_contents($m['conf'], $conf);
        fail("nginx не принял конфигурацию без этого сайта, удаление отменено:\n$err");
    }
    foreach (php_versions() as $p) {
        $pool = $p['pool_dir'] . "/dewiar-{$m['domain']}.conf";
        if (is_file($pool)) {
            unlink($pool);
            run(['systemctl', 'reload', $p['unit']], $o) === 0 || run(['systemctl', 'restart', $p['unit']], $o);
        }
    }
    unlink(META_DIR . "/{$m['domain']}.json");
    foreach ([rules_ngx_file($m['domain']), RULES_DIR . "/{$m['domain']}.json", traps_ngx_file($m['domain'])] as $rf) { // правила удалённого сайта не должны достаться новому сайту с тем же именем
        if (is_file($rf)) {
            unlink($rf);
        }
    }
    echo "Сайт {$m['domain']} отключён и убран из nginx.\n";
    echo "Файлы сайта сохранены в {$m['home']}. Удалите их вручную, если они больше не нужны.\n";
    exit(0);
}

/* ---------- Изоляция сайтов друг от друга ---------- */

/**
 * Каталог сайта, закрытый от соседей: владелец — пользователь сайта, группа — пользователь веб-сервера, права 0750.
 * nginx читает файлы через группу, PHP сайта — как владелец, а пользователь другого сайта в каталог войти не может.
 * Без этого взломанный сосед читал бы чужие файлы системной командой: open_basedir ограничивает только функции PHP.
 */
function site_home_close(array $m, string $webUser): bool
{
    return @chgrp($m['home'], $webUser) && @chmod($m['home'], 0750);
}

/** Своя временная папка сайта существует и принадлежит ему. Лежит рядом с public, из интернета недоступна. */
function site_tmp_ready(array $m): bool
{
    $tmp = $m['home'] . '/tmp';
    if (is_link($tmp)) {
        return false;
    }
    if (!is_dir($tmp) && !@mkdir($tmp, 0700)) {
        return false;
    }
    return @chown($tmp, $m['user']) && @chgrp($tmp, $m['user']) && @chmod($tmp, 0700);
}

/** Может ли посторонний пользователь системы добраться до файлов каталога: все каталоги на пути открыты «остальным». */
function dir_open_to_others(string $dir): bool
{
    $p = realpath($dir);
    if ($p === false || !is_dir($p)) {
        return false;
    }
    for ($q = $p; $q !== '/' && $q !== '' && $q !== '.'; $q = dirname($q)) {
        if (((int) @fileperms($q) & 0001) === 0) {
            return false;
        }
    }
    return true;
}

/**
 * Насколько сайты отделены друг от друга. Только читает, ничего не меняет.
 * Смотрит на владельца файлов сайта: сайты одного владельца ничем друг от друга не закрыты, взлом одного открывает
 * файлы остальных. И на права каталога: открыт ли он пользователям других сайтов.
 */
function iso_report(): array
{
    $sites = load_sites(false);
    $rows = [];
    $byUser = [];
    foreach ($sites as $domain => $s) {
        $m = site_meta((string) $domain);
        $dir = $m ? (string) $m['home'] : (string) ($s['root'] ?? '');
        if ($dir === '' || !is_dir($dir)) {
            continue; // прокси и переадресации: своих файлов на этом сервере нет
        }
        $pw = function_exists('posix_getpwuid') ? posix_getpwuid((int) fileowner($dir)) : false;
        $user = $pw ? (string) $pw['name'] : (string) fileowner($dir);
        $pool = '';
        if ($m && $m['type'] === 'php') {
            foreach (php_versions() as $p) {
                $pool .= (string) @file_get_contents($p['pool_dir'] . "/dewiar-{$m['domain']}.conf");
            }
        }
        $rows[(string) $domain] = ['domain' => (string) $domain, 'managed' => (bool) $m, 'user' => $user, 'dir' => $dir, 'open' => dir_open_to_others($dir),
            'type' => $m ? (string) $m['type'] : '', 'tmp' => !$m || $m['type'] !== 'php' ? null : (strpos($pool, "sys_temp_dir] = {$m['home']}/tmp") !== false ? 'own' : 'shared')];
        $byUser[$user][] = (string) $domain;
    }
    // Сайт, каталог которого лежит внутри каталога другого сайта того же пользователя, — часть того же проекта: файлы у них общие
    // по замыслу, разделять их незачем. Группой с общим пользователем считаются только РАЗНЫЕ проекты.
    $groups = [];
    foreach ($byUser as $user => $list) {
        if (count($list) < 2) {
            continue;
        }
        $real = [];
        foreach ($list as $d) {
            $real[$d] = rtrim((string) (realpath($rows[$d]['dir']) ?: $rows[$d]['dir']), '/') . '/';
        }
        usort($list, function ($a, $b) use ($real) {
            return [strlen($real[$a]), $a] <=> [strlen($real[$b]), $b];
        });
        $projects = []; // главный сайт => вложенные
        foreach ($list as $d) {
            $top = null;
            foreach (array_keys($projects) as $t) {
                if (strpos($real[$d], $real[$t]) === 0) {
                    $top = $t;
                    break;
                }
            }
            if ($top === null) {
                $projects[$d] = [];
            } else {
                $projects[$top][] = $d;
                $rows[$d]['inside'] = $top;
            }
        }
        if (count($projects) < 2) {
            continue; // один проект: делить пользователя ему не с кем
        }
        ksort($projects);
        $pr = [];
        foreach ($projects as $t => $inner) {
            sort($inner);
            $pr[] = ['site' => (string) $t, 'inner' => $inner];
        }
        sort($list);
        $groups[] = ['user' => (string) $user, 'sites' => $list, 'projects' => $pr];
    }
    usort($groups, function ($a, $b) {
        return count($b['projects']) <=> count($a['projects']);
    });
    ksort($rows);
    return ['sites' => array_values($rows), 'groups' => $groups];
}

/**
 * Проверка сайта настоящим запросом: кладём в каталог сайта файл и забираем его через nginx с самого сервера.
 * Для PHP-сайта файл ещё и исполняется и пробует создать временный файл. Возвращает '' при успехе или причину.
 */
function site_selftest(array $m): string
{
    $tag = bin2hex(random_bytes(8));
    $php = $m['type'] === 'php';
    $name = "dewiar-check-$tag." . ($php ? 'php' : 'txt');
    $file = $m['root'] . '/' . $name;
    $body = $php ? "<?php \$t = @tempnam(sys_get_temp_dir(), 'dw'); if (\$t) { @unlink(\$t); } echo '$tag:' . (\$t ? 'tmp-ok' : 'tmp-fail');\n" : "$tag:tmp-ok\n";
    if (@file_put_contents($file, $body) === false) {
        return 'не удалось положить проверочный файл в каталог сайта';
    }
    @chown($file, $m['user']);
    @chgrp($file, $m['user']);
    @chmod($file, 0644);
    $ssl = !empty($m['ssl']);
    $listen = (string) ($ssl ? $m['listen443'] : $m['listen80']); // «80», «1.2.3.4:80» или «[::]:80»
    $port = preg_match('/(\d+)\D*$/', $listen, $mp) ? $mp[1] : ($ssl ? '443' : '80');
    $ip = preg_match('/^(\d+\.\d+\.\d+\.\d+):/', $listen, $mi) && $mi[1] !== '0.0.0.0' ? $mi[1] : '127.0.0.1'; // nginx может слушать только свой адрес
    run(['curl', '-sk', '--max-time', '10', '--noproxy', '*', '--resolve', "{$m['domain']}:$port:$ip", '-o', '-', '-w', "\n%{http_code}",
        ($ssl ? 'https' : 'http') . "://{$m['domain']}:$port/$name"], $out);
    @unlink($file);
    $out = (string) $out;
    if (strpos($out, "$tag:tmp-ok") !== false) {
        return '';
    }
    if (strpos($out, "$tag:tmp-fail") !== false) {
        return 'PHP сайта не может создать временный файл';
    }
    return 'сайт не отдал проверочный файл (ответ сервера: ' . trim(substr($out, -3)) . ')';
}

/**
 * Усилить изоляцию сайта, созданного в панели: закрыть каталог от соседей и дать свою временную папку.
 * До изменений сайт проверяется настоящим запросом; если проверка не проходит ещё до них, ничего не меняем.
 * После изменений проверяется снова; не прошла — всё возвращается как было.
 */
function site_isolate(string $domain): void
{
    $m = site_meta(strtolower($domain));
    if (!$m) {
        fail('Кнопка работает для сайтов, созданных в панели. Устройство остальных сайтов панель не знает и права на их файлы не меняет.');
    }
    if (!is_dir($m['home']) || !is_dir($m['root'])) {
        fail('Каталог сайта не найден: ' . $m['home']);
    }
    $opt = site_options();
    $web = (string) $opt['web_user'];
    $why = site_selftest($m);
    if ($why !== '') {
        fail("Проверить сайт запросом не получилось: $why.\nБез проверки панель права не меняет. Ничего не изменено.");
    }
    $php = null;
    if ($m['type'] === 'php') {
        $php = site_php_inst($m);
        if (!$php) {
            fail("PHP-FPM {$m['php_ver']} на сервере не найден. Ничего не изменено.");
        }
    }
    $st = stat($m['home']);
    $poolFile = $php ? $php['pool_dir'] . "/dewiar-{$m['domain']}.conf" : null;
    $poolOld = $poolFile ? (string) @file_get_contents($poolFile) : '';
    $old = $m;
    $undo = function () use ($m, $st, $poolFile, $poolOld, $php, $old) {
        @chgrp($m['home'], (int) $st['gid']);
        @chmod($m['home'], $st['mode'] & 07777);
        if ($poolFile && $poolOld !== '') {
            file_put_contents($poolFile, $poolOld);
            run(['systemctl', 'reload', $php['unit']], $o) === 0 || run(['systemctl', 'restart', $php['unit']], $o);
        }
        file_put_contents(META_DIR . "/{$m['domain']}.json", json_encode($old, JSON_UNESCAPED_SLASHES));
    };
    $m['iso'] = 1;
    if (!site_home_close($m, $web)) {
        $undo();
        fail('Не удалось изменить права каталога сайта. Ничего не изменено.');
    }
    if ($php) {
        file_put_contents($poolFile, pool_text($m, $web));
        if (run([$php['bin'], '-t'], $t) !== 0) {
            $undo();
            fail("PHP-FPM не принял настройки со своей временной папкой, всё возвращено как было:\n$t");
        }
        run(['systemctl', 'reload', $php['unit']], $o) === 0 || run(['systemctl', 'restart', $php['unit']], $o);
        usleep(700000); // PHP-FPM перечитывает пулы не мгновенно
    }
    $why = site_selftest($m);
    if ($why !== '' && $php) { // пул мог ещё не подняться после перечитывания
        sleep(2);
        $why = site_selftest($m);
    }
    if ($why !== '') {
        $undo();
        fail("После изменений сайт не прошёл проверку: $why.\nВсё возвращено как было, сайт работает по-прежнему.");
    }
    file_put_contents(META_DIR . "/{$m['domain']}.json", json_encode($m, JSON_UNESCAPED_SLASHES));
    echo "Сайт {$m['domain']} отделён от соседних.\n";
    echo "Каталог {$m['home']} закрыт для пользователей других сайтов: читать его могут только сам сайт и веб-сервер.\n";
    if ($php) {
        echo "Временные файлы и загрузки PHP теперь лежат в {$m['home']}/tmp, а не в общей /tmp.\n";
    }
    echo "Сайт проверен настоящим запросом до и после изменений: отвечает.\n";
    exit(0);
}

/** Раз в сутки убираем из своих временных папок сайтов файлы старше трёх дней. От имени самого сайта: лишнего он не удалит. */
function site_tmp_gc(): void
{
    $stamp = dirname(META_DIR) . '/tmp-gc.stamp';
    if (time() - (int) @filemtime($stamp) < 86400) {
        return;
    }
    @touch($stamp);
    foreach (glob(META_DIR . '/*.json') ?: [] as $f) {
        $m = json_decode((string) @file_get_contents($f), true);
        if (is_array($m) && !empty($m['iso']) && is_dir($m['home'] . '/tmp') && !is_link($m['home'] . '/tmp')) {
            run(['runuser', '-u', (string) $m['user'], '--', 'find', $m['home'] . '/tmp', '-xdev', '-type', 'f', '-mtime', '+3', '-delete'], $o);
        }
    }
}

/* ---------- Журнал посещений сайта: включить, если он выключен в настройках nginx ---------- */

/**
 * Разбор текста настроек nginx на директивы с их местом в тексте: [глубина, текст, начало, конец].
 * Нужен, чтобы заменить одну директиву и не тронуть остальной файл. Комментарии и строки в кавычках пропускаются.
 */
function ngx_statements(string $src): array
{
    $out = [];
    $depth = 0;
    $start = null;
    $n = strlen($src);
    for ($i = 0; $i < $n; $i++) {
        $c = $src[$i];
        if ($c === '#') {
            $e = strpos($src, "\n", $i);
            $i = $e === false ? $n : $e;
            continue;
        }
        if ($c === '"' || $c === "'") {
            $start = $start ?? $i;
            for ($i++; $i < $n && $src[$i] !== $c; $i++) {
                if ($src[$i] === '\\') {
                    $i++;
                }
            }
            continue;
        }
        if ($c === ';' || $c === '{' || $c === '}') {
            if ($start !== null) {
                $out[] = [$depth, trim(substr($src, $start, $i - $start)), $start, $i, $c];
            }
            $start = null;
            $depth += $c === '{' ? 1 : ($c === '}' ? -1 : 0);
            continue;
        }
        if ($start === null && !ctype_space($c)) {
            $start = $i;
        }
    }
    return $out;
}

/** Есть ли для файла журнала ротация (иначе он будет расти без конца). */
function log_rotated(string $path): bool
{
    foreach (array_merge(['/etc/logrotate.conf'], (array) glob('/etc/logrotate.d/*')) as $f) {
        foreach ((array) @file((string) $f, FILE_IGNORE_NEW_LINES) as $line) {
            foreach (preg_split('/\s+/', trim(rtrim(trim((string) $line), '{'))) ?: [] as $pat) {
                if ($pat !== '' && $pat[0] === '/' && fnmatch($pat, $path)) {
                    return true;
                }
            }
        }
    }
    return false;
}

/**
 * Включить журнал посещений сайта, у которого в настройках стоит «access_log off».
 * Меняется только эта директива на уровне блока server (и у того же сайта с www); «off» внутри location не трогаем:
 * там журнал обычно выключают нарочно, для картинок и стилей. Перед применением nginx проверяет настройки,
 * при ошибке прежний файл возвращается.
 */
function site_log_on(string $domain): void
{
    $domain = strtolower($domain);
    $sites = preg_match(DOMAIN_RE, $domain) ? load_sites(false) : [];
    if (!isset($sites[$domain])) {
        fail('Такого сайта нет в настройках nginx.');
    }
    $twin = strncmp($domain, 'www.', 4) === 0 ? substr($domain, 4) : 'www.' . $domain;
    $want = [$domain => 1, $twin => 1];
    $plan = []; // файл => [новый текст, сколько замен]
    $elog = null;
    foreach (array_values(array_unique((array) $sites[$domain]['files'])) as $f) {
        $src = (string) @file_get_contents($f);
        $st = ngx_statements($src);
        $edits = [];
        foreach ($st as $i => $x) {
            if ($x[4] !== '{' || !preg_match('/^server$/', $x[1])) {
                continue;
            }
            $d = $x[0] + 1; // глубина директив этого блока server
            $mine = false;
            $offs = [];
            $own = null; // журнал ошибок этого блока: рядом с ним и будет журнал посещений
            for ($j = $i + 1; $j < count($st) && $st[$j][0] >= $d; $j++) {
                $y = $st[$j];
                if ($y[0] !== $d || $y[4] !== ';') {
                    continue;
                }
                if (preg_match('/^server_name\s+(.+)$/s', $y[1], $m)) {
                    foreach (preg_split('/\s+/', strtolower(trim($m[1]))) ?: [] as $nm) {
                        $mine = $mine || isset($want[$nm]);
                    }
                } elseif (preg_match('/^access_log\s+off$/', $y[1])) {
                    $offs[] = $y;
                } elseif (preg_match('#^error_log\s+(/[A-Za-z0-9._/-]+)#', $y[1], $m) && $m[1] !== '/dev/null') {
                    $own = $own ?? $m[1];
                }
            }
            if ($mine) {
                $edits = array_merge($edits, $offs);
                $elog = $elog ?? $own;
            }
        }
        if ($edits) {
            $plan[$f] = [$src, $edits];
        }
    }
    if (!$plan) {
        fail('В настройках этого сайта нет строки «access_log off» на уровне сайта: включать нечего.');
    }
    // Куда писать: рядом с журналом ошибок сайта, как это делает FastPanel; иначе в общий каталог журналов nginx.
    $base = strncmp($domain, 'www.', 4) === 0 ? substr($domain, 4) : $domain;
    $std = "/var/log/nginx/$base.access.log";
    $log = $std;
    if ($elog !== null && strpos(basename($elog), 'error') !== false && is_dir(dirname($elog))) {
        $near = dirname($elog) . '/' . preg_replace('/error(?!.*error)/', 'access', basename($elog));
        if (log_rotated($near) || !log_rotated($std)) {
            $log = $near;
        }
    }
    if (!is_dir(dirname($log))) {
        fail('Не найден каталог для журнала: ' . dirname($log));
    }
    if (!is_dir(CONF_BAK)) {
        mkdir(CONF_BAK, 0700, true);
    }
    $old = [];
    foreach ($plan as $f => [$src, $edits]) {
        $new = $src;
        usort($edits, function ($a, $b) {
            return $b[2] <=> $a[2];
        });
        foreach ($edits as $e) { // с конца, чтобы не сдвигать места остальных замен
            $new = substr($new, 0, $e[2]) . "access_log $log" . substr($new, $e[3]);
        }
        $old[$f] = $src;
        @file_put_contents(CONF_BAK . '/' . trim(str_replace('/', '_', $f), '_') . '.' . date('Ymd-His'), $src);
        if (file_put_contents($f, $new) === false) {
            foreach ($old as $ff => $c) {
                file_put_contents($ff, $c);
            }
            fail("Не удалось записать файл настроек: $f. Ничего не изменено.");
        }
    }
    $err = nginx_test_reload();
    if ($err !== null) {
        foreach ($old as $ff => $c) {
            file_put_contents($ff, $c);
        }
        nginx_test_reload();
        fail("nginx не принял настройки с включённым журналом, прежние файлы возвращены, сайт работает как раньше:\n$err");
    }
    echo "Журнал посещений сайта $base включён: $log\n";
    echo "«Экран» и аналитика начнут показывать запросы к сайту в течение минуты.\n";
    echo log_rotated($log) ? "Старые записи будут убираться сами: для этого файла на сервере настроена ротация.\n"
        : "Внимание: ротация для этого файла на сервере не настроена, журнал будет расти. Следите за местом на диске.\n";
    echo 'Прежние файлы настроек сохранены в ' . CONF_BAK . ".\n";
    exit(0);
}

/* ---------- Удаление сайта, созданного не в панели ---------- */

/**
 * Такой сайт панель не создавала и не знает, из чего он состоит, поэтому ничего не стирает:
 * файлы настроек nginx переносятся в хранилище, и сайт возвращается на место одной кнопкой.
 * Каталог сайта, базы, почта, сертификат и настройки Apache остаются как были.
 */
const SITES_OFF = CONF_BAK . '/removed-sites';

/** Один и тот же сайт под именем с www и без. */
function site_same(string $a, string $b): bool
{
    return $a === 'www.' . $b || $b === 'www.' . $a;
}

/** Сайты, описанные в тех же файлах nginx: при удалении файла исчезнут вместе с этим. */
function site_file_mates(array $sites, string $domain): array
{
    $files = (array) ($sites[$domain]['files'] ?? []);
    $out = [];
    foreach ($sites as $d => $s) {
        if ((string) $d !== $domain && array_intersect((array) ($s['files'] ?? []), $files)) {
            $out[] = (string) $d;
        }
    }
    return $out;
}

/** Что мешает убрать сайт кнопкой: текст причины или null, если можно. */
function site_remove_blocker(array $sites, string $domain): ?string
{
    if (!isset($sites[$domain])) {
        return 'Такого сайта нет в настройках nginx.';
    }
    $files = array_values(array_unique((array) $sites[$domain]['files']));
    if (!$files) {
        return 'У сайта не найден файл настроек nginx.';
    }
    $main = array_keys((array) ($GLOBALS['NGX'] ?? []))[0] ?? '/etc/nginx/nginx.conf';
    $panel = trim((string) @file_get_contents(PANEL_DOMAIN));
    $names = array_merge([$domain], (array) ($sites[$domain]['names'] ?? []));
    if ($panel !== '' && in_array($panel, $names, true)) {
        return 'По этому адресу открывается сама панель. Удалить его нельзя.';
    }
    foreach ($files as $f) {
        if ($f === $main || basename($f) === 'nginx.conf') {
            return "Сайт описан в общем файле настроек nginx ($f), а кнопкой убирается файл целиком. Уберите блок сайта в редакторе: «Настройки и версия PHP».";
        }
        if (basename($f) === PANEL_UI) {
            return 'Через этот сайт открывается сама панель. Удалить его нельзя.';
        }
        if (!is_file($f) && !is_link($f)) {
            return "Файл настроек не найден: $f";
        }
    }
    $others = [];
    foreach (site_file_mates($sites, $domain) as $mate) {
        if (!site_same($mate, $domain) || array_diff((array) $sites[$mate]['files'], $files)) {
            $others[] = $mate;
        }
    }
    if ($others) {
        return 'В файле настроек этого сайта описаны и другие сайты: ' . implode(', ', $others)
            . '. Кнопкой убирается файл целиком, поэтому они пропали бы тоже. Уберите блок сайта в редакторе: «Настройки и версия PHP».';
    }
    if (is_dir(SITES_OFF . '/' . $domain)) {
        return 'Сайт с таким именем уже лежит среди удалённых. Сначала верните его или сотрите его настройки: «Сайты» → «Удалённые сайты».';
    }
    return null;
}

/** Вернуть на место то, что успели перенести (откат удаления или отмена восстановления). */
function site_files_put_back(array $moved): void
{
    foreach (array_reverse($moved) as $x) {
        if ($x['kind'] === 'link') {
            @symlink($x['target'], $x['from']);
        } else {
            @rename($x['saved'], $x['from']);
        }
    }
}

function site_remove_foreign(string $domain): void
{
    if (!preg_match(DOMAIN_RE, $domain)) {
        fail('Некорректное имя сайта');
    }
    $sites = load_sites(false);
    $why = site_remove_blocker($sites, $domain);
    if ($why !== null) {
        fail($why);
    }
    $files = array_values(array_unique((array) $sites[$domain]['files']));
    $mates = site_file_mates($sites, $domain);
    $dir = SITES_OFF . '/' . $domain;
    if (!@mkdir($dir, 0700, true)) {
        fail('Не удалось создать хранилище для настроек сайта: ' . $dir);
    }
    $moved = [];
    foreach ($files as $i => $f) {
        // Ссылка (sites-enabled → sites-available) — это и есть «включён»: убираем ссылку, сам файл не трогаем
        $x = is_link($f) ? ['from' => $f, 'kind' => 'link', 'target' => (string) readlink($f)] : ['from' => $f, 'kind' => 'file', 'saved' => "$dir/$i.conf"];
        $ok = $x['kind'] === 'link' ? @unlink($f) : @rename($f, $x['saved']);
        if (!$ok) {
            site_files_put_back($moved);
            @rmdir($dir);
            fail("Не удалось убрать файл настроек: $f. Ничего не изменено.");
        }
        $moved[] = $x;
    }
    $err = nginx_test_reload();
    if ($err !== null) {
        site_files_put_back($moved);
        @rmdir($dir);
        nginx_test_reload();
        fail("nginx не принял настройки без этого сайта, удаление отменено, сайт работает как раньше:\n$err");
    }
    file_put_contents("$dir/site.json", json_encode(['domain' => $domain, 'with' => $mates, 'at' => time(), 'root' => $sites[$domain]['root'] ?? null,
        'files' => $moved], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));
    echo "Сайт $domain убран из nginx и больше не открывается.\n";
    if ($mates) {
        echo 'Вместе с ним убраны имена из того же файла: ' . implode(', ', $mates) . ".\n";
    }
    echo "Файлы сайта, базы данных, почта и сертификат не тронуты.\n";
    echo "Настройки сохранены. Вернуть сайт: «Сайты» → «Удалённые сайты» → «Вернуть».\n";
    exit(0);
}

/** Запись об удалённом сайте или null. Имя проверено: в путь попадает только доменное имя. */
function site_removed(string $domain): ?array
{
    if (!preg_match(DOMAIN_RE, $domain)) {
        return null;
    }
    $m = @json_decode((string) @file_get_contents(SITES_OFF . "/$domain/site.json"), true);
    return is_array($m) && ($m['domain'] ?? '') === $domain && is_array($m['files'] ?? null) ? $m : null;
}

function sites_removed(): array
{
    $out = [];
    foreach ((array) @scandir(SITES_OFF) as $d) {
        $m = $d === '.' || $d === '..' ? null : site_removed((string) $d);
        if ($m) {
            $out[] = ['domain' => $m['domain'], 'with' => (array) ($m['with'] ?? []), 'at' => (int) ($m['at'] ?? 0), 'root' => $m['root'] ?? null,
                'files' => array_column($m['files'], 'from')];
        }
    }
    usort($out, function ($a, $b) {
        return $b['at'] <=> $a['at'];
    });
    return $out;
}

function site_restore(string $domain): void
{
    $domain = strtolower($domain);
    $m = site_removed($domain);
    if (!$m) {
        fail('Среди удалённых такого сайта нет.');
    }
    $sites = load_sites(false);
    foreach (array_merge([$domain], (array) ($m['with'] ?? [])) as $n) {
        if (isset($sites[$n])) {
            fail("Сайт с именем $n уже есть на сервере. Вернуть прежние настройки поверх него нельзя.");
        }
    }
    foreach ($m['files'] as $x) {
        if (file_exists($x['from']) || is_link($x['from'])) {
            fail("На месте файла настроек уже лежит другой файл: {$x['from']}. Ничего не изменено.");
        }
        if ($x['kind'] === 'file' && !is_file($x['saved'])) {
            fail("Сохранённый файл настроек не найден: {$x['saved']}. Ничего не изменено.");
        }
    }
    $back = [];
    foreach ($m['files'] as $x) {
        if (!is_dir(dirname($x['from']))) {
            @mkdir(dirname($x['from']), 0755, true);
        }
        $ok = $x['kind'] === 'link' ? @symlink($x['target'], $x['from']) : @rename($x['saved'], $x['from']);
        if ($ok) {
            $back[] = $x;
        }
    }
    $err = count($back) === count($m['files']) ? nginx_test_reload() : 'Не все файлы настроек удалось вернуть на место.';
    if ($err !== null) {
        foreach (array_reverse($back) as $x) { // снова убираем: сервер должен остаться в рабочем состоянии
            $x['kind'] === 'link' ? @unlink($x['from']) : @rename($x['from'], $x['saved']);
        }
        nginx_test_reload();
        fail("nginx не принял настройки сайта, возврат отменён, сервер работает как до него:\n$err");
    }
    @unlink(SITES_OFF . "/$domain/site.json");
    @rmdir(SITES_OFF . "/$domain");
    echo "Сайт $domain возвращён: настройки на прежнем месте, nginx их принял.\n";
    exit(0);
}

function site_purge(string $domain): void
{
    $domain = strtolower($domain);
    $m = site_removed($domain);
    if (!$m) {
        fail('Среди удалённых такого сайта нет.');
    }
    foreach ($m['files'] as $x) {
        if ($x['kind'] === 'file' && strpos((string) $x['saved'], SITES_OFF . "/$domain/") === 0) {
            @unlink($x['saved']);
        }
    }
    @unlink(SITES_OFF . "/$domain/site.json");
    @rmdir(SITES_OFF . "/$domain");
    echo "Сохранённые настройки сайта $domain стёрты. Вернуть сайт кнопкой больше нельзя.\n";
    echo "Каталог сайта, базы данных и почта по-прежнему на сервере.\n";
    exit(0);
}

/* ---------- Сохранение конфигурации с проверкой и откатом ---------- */

function config_save(string $domain, string $path): void
{
    $new = (string) stream_get_contents(STDIN);
    if ($new === '' || strlen($new) > 524288) {
        fail('Пустой или слишком большой файл (предел 512 КБ)');
    }
    $new = str_replace("\r\n", "\n", $new);
    $kind = null;
    foreach (site_config($domain) as $f) {
        if ($f['file'] === $path) {
            $kind = $f['kind'];
        }
    }
    if ($kind === null) {
        fail('Этот файл не относится к выбранному сайту');
    }
    $old = (string) file_get_contents($path);
    if ($old === $new) {
        fail('Изменений нет');
    }
    $site = load_sites(false)[strtolower($domain)] ?? null;
    if ($site) {
        history_snap(strtolower($domain), $site, 'Состояние до изменений', 'панель'); // правка в редакторе тоже попадает в историю настроек
    }
    if (!is_dir(CONF_BAK)) {
        mkdir(CONF_BAK, 0700, true);
    }
    $bak = CONF_BAK . '/' . trim(str_replace('/', '_', $path), '_') . '.' . date('Ymd-His');
    file_put_contents($bak, $old);
    file_put_contents($path, $new);
    if ($kind === 'nginx') {
        $err = nginx_test_reload();
    } else {
        $ctl = which(['apache2ctl', 'apachectl']);
        $err = ($ctl && run([$ctl, '-t'], $out) !== 0) ? (string) $out : null;
        if ($err === null && run(['systemctl', 'reload', 'apache2'], $out) !== 0 && run(['systemctl', 'reload', 'httpd'], $out) !== 0) {
            $err = (string) $out;
        }
    }
    if ($err !== null) {
        file_put_contents($path, $old);
        if ($kind === 'nginx') {
            nginx_test_reload();
        }
        fail("Проверка не пройдена, прежний файл возвращён, сайты работают как раньше:\n$err");
    }
    if ($site) {
        history_snap(strtolower($domain), $site, 'Правка в редакторе настроек: ' . basename($path), (string) ($GLOBALS['argv'][4] ?? ''));
    }
    echo "Сохранено и применено. Прежняя версия файла: $bak\nВернуться к любому прежнему состоянию можно в «Правила сайта» → «История настроек».\n";
    exit(0);
}

/* ---------- Перезагрузка конфигурации и сервера ---------- */

function service_reload(string $unit): void
{
    if (!preg_match('/^(nginx|apache2|httpd|(fp2-)?php[0-9.]*-?fpm)\.service$/', $unit)) {
        fail('Для этой службы доступен только перезапуск');
    }
    if ($unit === 'nginx.service' && run([NGINX_BIN, '-t'], $out) !== 0) {
        fail("Конфигурация nginx содержит ошибку, действие отменено:\n$out");
    }
    if ($unit === 'apache2.service' || $unit === 'httpd.service') {
        $ctl = which(['apache2ctl', 'apachectl']);
        if ($ctl && run([$ctl, '-t'], $out) !== 0) {
            fail("Конфигурация Apache содержит ошибку, действие отменено:\n$out");
        }
    }
    $rc = run(['systemctl', 'reload', $unit], $out);
    echo trim((string) $out), "\n", $rc === 0 ? "Конфигурация $unit перечитана без остановки службы.\n" : "Не удалось перечитать конфигурацию.\n";
    exit($rc === 0 ? 0 : 1);
}

function which(array $names): ?string
{
    foreach ($names as $n) {
        foreach (explode(':', (string) getenv('PATH')) as $dir) {
            if ($dir !== '' && is_executable("$dir/$n")) {
                return "$dir/$n";
            }
        }
    }
    return null;
}

/* ---------- Базы данных ---------- */

const DUMP_DIR = '/var/backups/dewiar-panel';
const DB_RE    = '/^[A-Za-z0-9_\-]{1,64}$/';
const DUMP_RE  = '/^[A-Za-z0-9_\-]{1,64}-\d{8}-\d{6}\.sql\.gz$/';

function list_databases(): array
{
    $bin = which(['mariadb', 'mysql']);
    if (!$bin) {
        fail('На сервере нет базы данных MariaDB. Поставьте её кнопкой: «Сервер» → «Компоненты».');
    }
    $sql = 'SELECT s.schema_name, COALESCE(SUM(t.data_length + t.index_length), 0), COUNT(t.table_name) '
        . 'FROM information_schema.schemata s LEFT JOIN information_schema.tables t ON t.table_schema = s.schema_name '
        . 'GROUP BY s.schema_name ORDER BY s.schema_name';
    if (run([$bin, '-N', '-B', '-e', $sql], $out) !== 0) {
        fail("Не удалось подключиться к MySQL от имени root. Проверьте /root/.my.cnf.\n" . trim((string) $out));
    }
    $res = [];
    foreach (explode("\n", (string) $out) as $line) {
        $c = explode("\t", $line);
        if (count($c) !== 3 || in_array($c[0], ['information_schema', 'performance_schema', 'mysql', 'sys'], true)) {
            continue;
        }
        $res[] = ['name' => $c[0], 'size' => (float) $c[1], 'tables' => (int) $c[2]];
    }
    return $res;
}

function db_dump(string $name): void
{
    if (!preg_match(DB_RE, $name) || !in_array($name, array_column(list_databases(), 'name'), true)) {
        fail('База данных не найдена');
    }
    $bin = which(['mariadb-dump', 'mysqldump']);
    if (!$bin) {
        fail('Программа mysqldump не найдена на сервере');
    }
    if (!is_dir(DUMP_DIR)) {
        mkdir(DUMP_DIR, 0700, true);
    }
    $path = DUMP_DIR . '/' . $name . '-' . date('Ymd-His') . '.sql';
    $p = proc_open([$bin, '--single-transaction', '--quick', '--routines', '--triggers', '--events', $name],
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', $path, 'w'], 2 => ['pipe', 'w']], $pipes);
    $err = is_resource($p) ? (string) stream_get_contents($pipes[2]) : 'не удалось запустить';
    $rc = is_resource($p) ? proc_close($p) : 127;
    if ($rc !== 0) {
        @unlink($path);
        fail("Дамп не создан:\n" . trim($err));
    }
    if (run(['gzip', '-f', $path], $out) !== 0) {
        @unlink($path);
        fail("Не удалось сжать дамп:\n$out");
    }
    chmod($path . '.gz', 0600);
    echo 'Дамп создан: ', basename($path), '.gz (', number_format(filesize($path . '.gz') / 1048576, 2, ',', ' '), " МБ)\n";
    echo 'Хранится на сервере в ', DUMP_DIR, ", скачать можно со страницы «Базы данных».\n";
    exit(0);
}

function list_dumps(): array
{
    $res = [];
    foreach (is_dir(DUMP_DIR) ? scandir(DUMP_DIR) : [] as $f) {
        if (preg_match(DUMP_RE, $f)) {
            $res[] = ['file' => $f, 'size' => filesize(DUMP_DIR . "/$f"), 'time' => filemtime(DUMP_DIR . "/$f")];
        }
    }
    usort($res, function ($a, $b) {
        return $b['time'] <=> $a['time'];
    });
    return $res;
}

function dump_path(string $file): string
{
    if (!preg_match(DUMP_RE, $file) || !is_file(DUMP_DIR . "/$file")) {
        fail('Файл дампа не найден');
    }
    return DUMP_DIR . "/$file";
}

/* ---------- Просмотр конфигурации сайта ---------- */

const APACHE_DIRS = ['/etc/apache2', '/etc/httpd'];

function site_config(string $domain): array
{
    $domain = strtolower($domain);
    $sites = preg_match(DOMAIN_RE, $domain) ? load_sites(false) : [];
    if (!isset($sites[$domain])) {
        fail('Домен не найден в конфигурации nginx');
    }
    $res = [];
    foreach ($sites[$domain]['files'] as $f) {
        $res[] = ['kind' => 'nginx', 'file' => $f, 'content' => (string) @file_get_contents($f)];
    }
    $seen = [];
    $re = '/^\s*Server(Name|Alias)\s[^\n]*(?<![\w.-])' . preg_quote($domain, '/') . '(?![\w.-])/mi';
    foreach (APACHE_DIRS as $dir) {
        if (!is_dir($dir)) {
            continue;
        }
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS | FilesystemIterator::FOLLOW_SYMLINKS));
        foreach ($it as $file) {
            $real = realpath((string) $file);
            if (!$real || isset($seen[$real]) || substr($real, -5) !== '.conf' || filesize($real) > 524288) {
                continue;
            }
            $seen[$real] = true;
            $content = (string) @file_get_contents($real);
            if (preg_match($re, $content)) {
                $res[] = ['kind' => 'apache', 'file' => $real, 'content' => $content];
            }
        }
    }
    return $res;
}

/* ---------- Безопасность: версии, обновления, защитные меры ---------- */

function pkg_of(?string $bin): ?string
{
    $real = $bin ? realpath($bin) : false;
    if (!$real || !which(['dpkg']) || run(['dpkg', '-S', $real], $o) !== 0) {
        return null;
    }
    return trim(explode(':', (string) $o)[0]) ?: null;
}

/**
 * Вывод «apt list --upgradable». Команда занимает секунды, а нужна на нескольких страницах, поэтому ответ запоминается,
 * пока не изменились установленные пакеты, списки репозиториев или их настройки. По времени ответ не устаревает раньше,
 * чем изменится хоть что-то из этого, но дольше шести часов не живёт.
 */
function apt_upgradable(): string
{
    $key = function (): string {
        $k = [];
        foreach (['/var/lib/dpkg/status', '/var/lib/apt/lists', '/etc/apt/sources.list', '/etc/apt/sources.list.d'] as $f) {
            clearstatcache(true, $f);
            $k[] = (string) @filemtime($f);
        }
        return implode(':', $k);
    };
    $file = '/var/lib/dewiar-checks/apt-upgradable-c.json'; // «-c»: ответ на английском; прежний файл мог хранить ответ на языке системы
    $c = json_decode((string) @file_get_contents($file), true);
    if (is_array($c) && ($c['key'] ?? '') === $key() && time() - (int) ($c['time'] ?? 0) < 21600) {
        return (string) ($c['out'] ?? '');
    }
    run(['apt', 'list', '--upgradable'], $o);
    if (!is_dir(dirname($file))) {
        @mkdir(dirname($file), 0755, true);
    }
    @file_put_contents($file, json_encode(['key' => $key(), 'time' => time(), 'out' => (string) $o], JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
    @chmod($file, 0600);
    return (string) $o;
}

function pkg_origin(?string $pkg): ?string
{
    if (!$pkg || run(['apt-cache', 'policy', $pkg], $o) !== 0) {
        return null;
    }
    if (preg_match('/\*\*\*[^\n]*\n\s+\d+\s+(\S+)/', (string) $o, $m)) {
        if ($m[1] !== '/var/lib/dpkg/status') {
            return (string) (parse_url($m[1], PHP_URL_HOST) ?: $m[1]);
        }
        // Установленной версии в репозиториях нет. Это ещё не значит, что пакет брошен: чаще в репозитории уже лежит версия новее.
        if (preg_match('/^\s+\d+\s+(https?:\S+)/m', (string) $o, $r)) {
            return (string) (parse_url($r[1], PHP_URL_HOST) ?: $r[1]) . ' (там уже версия новее установленной)';
        }
        return 'нет в подключённых репозиториях';
    }
    return null;
}

/** Упомянуто ли исправление уязвимости в журнале изменений пакета (так дистрибутивы отмечают перенесённые исправления). */
function changelog_has(?string $pkg, string $cve): bool
{
    foreach ($pkg ? (glob("/usr/share/doc/$pkg/changelog*") ?: []) : [] as $f) {
        if (substr($f, -3) === '.gz') {
            run(['zcat', $f], $c);
        } else {
            $c = (string) @file_get_contents($f);
        }
        if (strpos((string) $c, $cve) !== false) {
            return true;
        }
    }
    return false;
}

function security_report(): array
{
    load_sites(false);
    $raw = (string) $GLOBALS['NGX_RAW'];
    $r = ['nginx' => null, 'apache' => null, 'php' => [], 'updates' => null];

    run([NGINX_BIN, '-v'], $o);
    if (preg_match('~nginx/([\d.]+)~', (string) $o, $m)) {
        $pkg = pkg_of(which([NGINX_BIN]));
        $r['nginx'] = ['version' => $m[1], 'pkg' => $pkg, 'origin' => pkg_origin($pkg),
            'http2' => (bool) preg_match('/^\s*listen\s[^;#]*\shttp2\b|^\s*http2\s+on\s*;/m', $raw),
            'keep_conn' => (bool) preg_match('/^\s*fastcgi_keep_conn\s+on\s*;/m', $raw),
            'backport' => changelog_has($pkg, 'CVE-2026-123007')];
    }

    $ab = which(['apache2', 'httpd']);
    if ($ab && run([$ab, '-v'], $o) === 0 && preg_match('~Apache/([\d.]+)~', (string) $o, $m)) {
        $pkg = pkg_of($ab);
        $ctl = which(['apache2ctl', 'apachectl']);
        $mods = '';
        if ($ctl) {
            run([$ctl, '-M'], $mods);
        }
        $r['apache'] = ['version' => $m[1], 'pkg' => $pkg, 'origin' => pkg_origin($pkg),
            'http2' => strpos((string) $mods, 'http2_module') !== false,
            'can_dismod' => which(['a2dismod']) !== null,
            'backport' => changelog_has($pkg, 'CVE-2026-119618')];
    }

    $bins = [];
    $poolDirs = [];
    foreach (php_versions() as $p) {
        $bins[$p['bin']] = $p['unit'];
        $poolDirs[$p['unit']] = $p['pool_dir'];
    }
    foreach (array_merge(glob('/opt/php*/bin/php') ?: [], array_filter([which(['php'])])) as $b) {
        $bins += [$b => null];
    }
    $seen = [];
    $src = array_column(php_versions(), 'src', 'unit');
    foreach ($bins as $bin => $unit) {
        run([$bin, '-v'], $o);
        // Службы показываются все: одна версия может стоять дважды. Программа без службы с уже показанной версией — та же сборка.
        if (!preg_match('/PHP (\d+\.\d+\.\d+)/', (string) $o, $m) || (!$unit && isset($seen[$m[1]]))) {
            continue;
        }
        $seen[$m[1]] = true;
        run([$bin, '-i'], $info);
        $pkg = pkg_of($bin);
        $use = $unit ? php_unit_use((string) $unit, $poolDirs[$unit] ?? '') : null; // работает ли служба и есть ли у неё сайты
        // Сборка без службы (у FASTPANEL это /opt/phpNN): используется, только если на неё ссылаются настройки веб-сервера
        $refs = !$unit && preg_match('~^(/opt/php[^/]+)/~', (string) $bin, $pm) ? strpos(web_conf_text(), $pm[1] . '/') !== false : null;
        $r['php'][] = ['version' => $m[1], 'unit' => $unit, 'bin' => $bin, 'pkg' => $pkg, 'origin' => pkg_origin($pkg), 'src' => $unit ? ($src[$unit] ?? 'system') : '',
            'active' => $use ? $use['active'] : null, 'enabled' => $use ? $use['enabled'] : null, 'pools' => $use ? $use['pools'] : null, 'idle' => $use ? $use['idle'] : null,
            'sites' => $use ? $use['sites'] : [], 'used' => $use ? $use['active'] : ($refs ?? true), 'refs' => $refs, // остановленная служба не обслуживает сайты
            'upload_progress' => (bool) preg_match('/session\.upload_progress\.enabled => On/i', (string) $info),
            'backport' => changelog_has($pkg, 'CVE-2026-129289')];
    }

    if (which(['apt'])) {
        $o = apt_upgradable();
        $all = [];
        foreach (explode("\n", (string) $o) as $line) {
            if (preg_match('~^([a-z0-9.+\-]+)/\S+\s+(\S+)\s+\S+\s+\[upgradable from: ([^\]]+)\]~', $line, $m)) {
                $all[] = ['pkg' => $m[1], 'new' => $m[2], 'old' => $m[3]];
            }
        }
        $web = array_values(array_filter($all, function ($u) {
            return (bool) preg_match('/^(nginx|apache2|libapache2|php|fp2-|fastpanel2-php|libnginx|openssl|libssl)/', $u['pkg']);
        }));
        $stamp = @filemtime('/var/lib/apt/periodic/update-success-stamp') ?: (@filemtime('/var/lib/apt/lists') ?: 0);
        $r['updates'] = ['total' => count($all), 'web' => $web, 'checked' => $stamp];
        foreach ($all as $u) { // для nginx обновление идёт отдельной кнопкой, с проверкой сайтов и возвратом
            if ($r['nginx'] && $u['pkg'] === ($r['nginx']['pkg'] ?? 'nginx')) {
                $r['nginx']['upgrade'] = ['old' => $u['old'], 'new' => $u['new'], 'back' => nginx_upgrade_back([$u['pkg'] => [$u['old'], $u['new']]])];
            }
        }
    }
    return $r;
}

function sec_refresh(): void
{
    if (!which(['apt-get'])) {
        fail('На этом сервере нет apt. Обновления проверяются средствами системы (yum или dnf) по SSH.');
    }
    $rc = run_human(['apt-get', 'update'], $out);
    echo trim((string) $out), "\n";
    exit($rc === 0 ? 0 : 1);
}

/** Пакеты веб-сервера и PHP, для которых есть обновление. nginx сюда не входит: у него своя кнопка с проверкой сайтов и возвратом. */
function sec_upgrade_pkgs(): array
{
    $rep = security_report();
    return array_values(array_filter(array_column($rep['updates']['web'] ?? [], 'pkg'), function ($p) {
        return !preg_match('/^(nginx|libnginx-mod)/', $p);
    }));
}

/** Пакет — сама другая панель управления (не её сборки PHP): такие панель без человека не обновляет. */
function pkg_foreign_panel(string $pkg): string
{
    if (preg_match('/^fastpanel2?(-(?!php\d|fphp)[a-z0-9-]+)?$/', $pkg)) {
        return 'FASTPANEL';
    }
    foreach (['hestia' => 'Hestia', 'vesta' => 'Vesta', 'ispmanager' => 'ispmanager', 'ispsystem' => 'ispmanager', 'psa' => 'Plesk', 'plesk' => 'Plesk', 'cpanel' => 'cPanel', 'aapanel' => 'aaPanel', 'cyberpanel' => 'CyberPanel'] as $pre => $name) {
        if (strpos($pkg, $pre) === 0) {
            return $name;
        }
    }
    return '';
}

/** Что установка изменила бы на самом деле: [удалит, [пакет => [было, станет]]]. Ничего не ставит. */
function apt_simulate(array $pkgs): array
{
    run(array_merge(['apt-get', 'install', '-s', '--only-upgrade'], $pkgs), $sim);
    preg_match_all('/^Remv (\S+)/m', (string) $sim, $rm);
    preg_match_all('/^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+)/m', (string) $sim, $m, PREG_SET_ORDER);
    $inst = [];
    foreach ($m as $x) {
        $inst[$x[1]] = [$x[2], $x[3]];
    }
    return [$rm[1], $inst];
}

/** Службы веб-сервера и PHP, которые сейчас работают. */
function web_units_up(): array
{
    $up = [];
    foreach (list_services() as $sv) {
        if (preg_match('/^(nginx|apache2|httpd|(fp2-)?php[0-9.]*-?fpm)\.service$/', $sv['unit']) && in_array($sv['active'], ['active', 'activating', 'reloading'], true)) {
            $up[] = $sv['unit'];
        }
    }
    return $up;
}

/**
 * После установки пакетов: службы веб-сервера и PHP, которые работали до неё и не работают теперь, запускаются заново.
 * Три попытки с паузой: если сеть в эту секунду переподключалась, адрес успевает вернуться. Возвращает строки отчёта.
 */
function web_revive(array $before): array
{
    $rep = [];
    foreach (array_diff($before, web_units_up()) as $unit) {
        $name = preg_replace('/\.service$/', '', $unit);
        $ok = false;
        $why = '';
        for ($i = 0; $i < 3 && !$ok; $i++) {
            if ($i) {
                sleep(3);
            }
            if ($unit === 'nginx.service' && run([NGINX_BIN, '-t'], $t) !== 0) {
                $why = trim((string) $t);
                continue;
            }
            run(['systemctl', 'start', $unit], $o);
            usleep(700000);
            run(['systemctl', 'is-active', $unit], $act);
            $ok = trim((string) $act) === 'active';
            $why = trim((string) $o);
        }
        $rep[] = $ok ? "Служба $name после установки не работала: панель запустила её заново."
            : "Служба $name после установки не работает, и запустить её не удалось" . ($why !== '' ? ":\n" . mb_substr($why, -600) : '.');
    }
    return $rep;
}

/** Запускает обновление пакетов отдельной задачей: вместе с ними перезапускается nginx, через который может открываться панель. */
function sec_upgrade_start(): void
{
    if (bg_job_result('sec-upgrade')['running']) {
        echo "Обновление пакетов уже идёт.\n";
        exit(0);
    }
    if (!sec_upgrade_pkgs()) {
        fail('Для Apache и PHP обновлений в репозиториях нет. Нажмите «Проверить обновления» и повторите. nginx обновляется своей кнопкой в карточке nginx.');
    }
    bg_job_start('sec-upgrade', ['sec-upgrade-run']);
    echo "STARTED\n";
    exit(0);
}

function sec_upgrade(): void
{
    $pkgs = sec_upgrade_pkgs();
    if (!$pkgs) {
        fail('Для Apache и PHP обновлений в репозиториях нет. Нажмите «Проверить обновления» и повторите.');
    }
    putenv('DEBIAN_FRONTEND=noninteractive');
    // Сначала смотрим, что установка изменит на самом деле: вместе с запрошенными пакетами система может потянуть другие.
    $skipped = [];
    [$rm, $inst] = apt_simulate($pkgs);
    $foreign = array_filter(array_map('pkg_foreign_panel', array_keys($inst)));
    if ($rm || $foreign) { // разбираем по одному: ставим только то, что ничего не удаляет и не трогает чужую панель управления
        $keep = [];
        foreach ($pkgs as $p) {
            [$r1, $i1] = apt_simulate([$p]);
            $f1 = array_values(array_unique(array_filter(array_map('pkg_foreign_panel', array_keys($i1)))));
            if ($r1) {
                $skipped[$p] = 'его обновление удалило бы пакеты: ' . implode(', ', $r1);
            } elseif ($f1) {
                $skipped[$p] = 'вместе с ним обновилась бы сама панель ' . implode(', ', $f1);
            } else {
                $keep[] = $p;
            }
        }
        $pkgs = $keep;
        [$rm, $inst] = $pkgs ? apt_simulate($pkgs) : [[], []];
    }
    foreach ($skipped as $p => $why) {
        echo "Пропущен $p: $why.\n";
    }
    if ($skipped) {
        echo "Такие обновления панель без вас не ставит. Если они нужны, поручите их ИИ-помощнику: он покажет, что изменится, и спросит подтверждение.\n\n";
    }
    if (!$pkgs || $rm) {
        fail($pkgs ? 'Обновление удалило бы пакеты: ' . implode(', ', $rm) . '. Панель так не делает.' : 'Ставить нечего: все обновления из списка затрагивают не только веб-сервер и PHP.');
    }
    echo 'Обновляются пакеты: ', implode(', ', $pkgs), "\n";
    if ($extra = array_diff(array_keys($inst), $pkgs)) {
        echo 'Вместе с ними система обновит: ', implode(', ', $extra), "\n";
    }
    echo "\n";
    $before = web_units_up();
    $rc = run(array_merge(['apt-get', 'install', '--only-upgrade', '-y', '-q', '-o', 'Dpkg::Use-Pty=0', '-o', 'Dpkg::Options::=--force-confold', '-o', 'Dpkg::Options::=--force-confdef'], $pkgs), $out);
    echo trim((string) $out), "\n";
    // Службы проверяются дважды с паузой: сразу после установки служба может ещё останавливаться и выглядеть работающей.
    // И при ошибке установки тоже: сайты важнее.
    $revived = [];
    for ($pass = 0; $pass < 2; $pass++) {
        sleep(2);
        $revived = array_merge($revived, web_revive($before));
    }
    if ($revived) {
        echo "\n", implode("\n", array_unique($revived)), "\n";
    }
    if ($rc !== 0) {
        fail('Обновление завершилось с ошибкой, подробности выше.');
    }
    $down = array_diff($before, web_units_up());
    $err = in_array('nginx.service', $before, true) && !in_array('nginx.service', $down, true) ? nginx_test_reload() : null;
    echo $err === null && !$down ? "\nПакеты обновлены. Веб-сервер и PHP работают: " . implode(', ', array_map(function ($u) {
        return preg_replace('/\.service$/', '', $u);
    }, $before)) . ".\n" : ($err !== null ? "\nПакеты обновлены, но nginx сообщает об ошибке конфигурации:\n$err\n" : "\nПакеты обновлены, но не работают службы: " . implode(', ', $down) . ". Откройте «Сервер» → «Службы».\n");
    if (preg_match('/Services to be restarted|outdated (libraries|binaries)/i', (string) $out)) {
        echo "Остальные службы система сама не перезапускала: какие из них ещё работают на прежних библиотеках, она перечислила выше. Они обновятся при перезагрузке сервера.\n";
    }
    exit($err === null && !$down ? 0 : 1);
}

/* ---------- Подъём веб-сервера после сбоя ---------- */

const WEB_HEAL_FLAG = '/etc/dewiar-panel/web-heal';
const WEB_HEAL_LOG = '/var/lib/dewiar-checks/web-heal.log';

function web_heal_dropin(string $unit): string
{
    return "/etc/systemd/system/$unit.d/dewiar-heal.conf";
}

/** Службы веб-сервера, которые есть на этом сервере: как они ведут себя при сбое запуска и работают ли сейчас. */
function web_heal_units(): array
{
    $res = [];
    foreach (['nginx.service', 'apache2.service', 'httpd.service'] as $unit) {
        run(['systemctl', 'show', $unit, '-p', 'LoadState', '-p', 'Restart', '-p', 'ActiveState', '-p', 'UnitFileState'], $o);
        $v = [];
        foreach (explode("\n", (string) $o) as $line) {
            if (strpos($line, '=') !== false) {
                [$k, $val] = explode('=', $line, 2);
                $v[$k] = trim($val);
            }
        }
        if (($v['LoadState'] ?? '') !== 'loaded') {
            continue;
        }
        $res[] = ['unit' => $unit, 'restart' => $v['Restart'] ?? '', 'active' => $v['ActiveState'] ?? '', 'enabled' => ($v['UnitFileState'] ?? '') === 'enabled',
            'own' => is_file(web_heal_dropin($unit)), 'heals' => in_array($v['Restart'] ?? '', ['on-failure', 'always'], true)];
    }
    return $res;
}

function web_heal_state(): array
{
    $last = '';
    if (is_file(WEB_HEAL_LOG)) {
        $lines = array_filter(explode("\n", trim((string) file_get_contents(WEB_HEAL_LOG))));
        $last = (string) end($lines);
    }
    return ['systemd' => which(['systemctl']) !== null && is_dir('/run/systemd/system'), 'on' => is_file(WEB_HEAL_FLAG), 'units' => web_heal_units(), 'last' => $last];
}

/**
 * Включает или выключает подъём веб-сервера после сбоя. Включение: службам nginx и Apache, которые сами не повторяют неудачный
 * запуск, добавляется настройка systemd «повторить через 5 секунд» отдельным файлом; сами службы не перезапускаются.
 * Выключение убирает только файлы панели.
 */
function web_heal_set(bool $on): void
{
    $units = web_heal_units();
    if (!$units) {
        fail('На сервере не найдены службы nginx или Apache под управлением systemd: включать нечего.');
    }
    $changed = [];
    foreach ($units as $u) {
        $f = web_heal_dropin($u['unit']);
        $name = preg_replace('/\.service$/', '', $u['unit']);
        if ($on && !$u['heals'] && !$u['own']) {
            if (!is_dir(dirname($f))) {
                mkdir(dirname($f), 0755, true);
            }
            file_put_contents($f, "# Dewiar Server Panel: если служба не смогла запуститься или упала, система повторит запуск через 5 секунд.\n"
                . "# Остановку человеком это не затрагивает. Убирается кнопкой в панели: «Сервер» → «Службы».\n[Service]\nRestart=on-failure\nRestartSec=5s\n");
            $changed[] = $name;
        } elseif (!$on && $u['own']) {
            unlink($f);
            @rmdir(dirname($f)); // каталог убирается, только если в нём не осталось чужих файлов
            $changed[] = $name;
        }
    }
    if ($changed) {
        run(['systemctl', 'daemon-reload'], $o);
    }
    if ($on) {
        file_put_contents(WEB_HEAL_FLAG, date('c') . "\n");
        $bad = [];
        foreach (web_heal_units() as $u) {
            if (!$u['heals']) {
                $bad[] = preg_replace('/\.service$/', '', $u['unit']);
            }
        }
        if ($bad) {
            foreach ($bad as $b) {
                @unlink(web_heal_dropin("$b.service"));
                @rmdir(dirname(web_heal_dropin("$b.service")));
            }
            run(['systemctl', 'daemon-reload'], $o);
            @unlink(WEB_HEAL_FLAG);
            fail('Система не приняла настройку для: ' . implode(', ', $bad) . ". Файлы панели убраны, всё осталось как было.\nНажмите «Разобраться с ИИ» или сообщите об ошибке кнопкой с жучком.");
        }
        echo $changed ? 'Включено для: ' . implode(', ', $changed) . ".\n" : "Службы веб-сервера уже настроены повторять запуск: менять было нечего.\n";
        echo "Если служба не сможет запуститься или упадёт, система повторит запуск через 5 секунд, и так пока не получится.\n"
            . "Раз в 5 минут панель дополнительно проверяет, что веб-сервер работает, и запускает его, если система сдалась.\n"
            . "Остановку кнопкой «Остановить» или командой это не затрагивает. Сами службы сейчас не перезапускались.\n";
    } else {
        @unlink(WEB_HEAL_FLAG);
        echo $changed ? 'Настройка панели убрана у: ' . implode(', ', $changed) . ".\n" : '';
        echo "Подъём после сбоя выключен: службы ведут себя так, как задано в системе. Сами службы не перезапускались.\n";
    }
    exit(0);
}

/**
 * Раз в 5 минут: служба веб-сервера включена в автозапуск, но systemd считает её упавшей и больше не пробует. Панель проверяет
 * настройки и запускает её. Остановленную человеком службу (она «inactive», а не «failed») не трогает.
 */
function web_heal_run(): void
{
    if (!is_file(WEB_HEAL_FLAG)) {
        return;
    }
    foreach (web_heal_units() as $u) {
        if (!$u['enabled'] || $u['active'] !== 'failed') {
            continue;
        }
        $name = preg_replace('/\.service$/', '', $u['unit']);
        if ($u['unit'] === 'nginx.service' && run([NGINX_BIN, '-t'], $t) !== 0) {
            $res = 'не запущен: в настройках ошибка';
        } else {
            run(['systemctl', 'start', $u['unit']], $o);
            run(['systemctl', 'is-active', $u['unit']], $act);
            $res = trim((string) $act) === 'active' ? 'запущен панелью' : 'запустить не удалось';
        }
        $lines = is_file(WEB_HEAL_LOG) ? array_slice(explode("\n", trim((string) file_get_contents(WEB_HEAL_LOG))), -49) : [];
        $lines[] = date('d.m.Y H:i') . " · $name лежал после сбоя · $res";
        file_put_contents(WEB_HEAL_LOG, implode("\n", $lines) . "\n");
    }
}

/** Удаляет временный каталог со всем содержимым. Работает только внутри каталога проверок панели. */
function tmp_tree_drop(string $dir): void
{
    if (strpos($dir, '/var/lib/dewiar-checks/') !== 0 || !is_dir($dir) || is_link($dir)) {
        return;
    }
    foreach (scandir($dir) ?: [] as $f) {
        if ($f === '.' || $f === '..') {
            continue;
        }
        $path = "$dir/$f";
        is_dir($path) && !is_link($path) ? tmp_tree_drop($path) : @unlink($path);
    }
    @rmdir($dir);
}

/**
 * Что изменит обновление nginx: [план, ошибка]. План — [пакет => [прежняя версия, новая]]; вместе с nginx обновляются только
 * его собственные пакеты (в Ubuntu это nginx-common и модули). Ничего не устанавливает.
 */
function nginx_upgrade_plan(): array
{
    $pkg = pkg_of(which([NGINX_BIN])) ?: 'nginx';
    run(['apt-get', 'install', '-s', '--only-upgrade', $pkg], $sim);
    if (preg_match_all('/^Remv (\S+)/m', (string) $sim, $rm)) {
        return [[], 'Обновление nginx удалило бы пакеты: ' . implode(', ', $rm[1]) . '. Панель так не делает: разберитесь с помощником, почему.'];
    }
    preg_match_all('/^Inst (\S+) \[([^\]]+)\] \((\S+)/m', (string) $sim, $m, PREG_SET_ORDER);
    $plan = [];
    foreach ($m as $x) {
        if (!preg_match('/^(nginx|libnginx-mod)/', $x[1])) {
            return [[], "Вместе с nginx обновился бы пакет {$x[1]}, который к нему не относится. Панель обновляет только nginx: остальное ставьте обычным обновлением системы."];
        }
        $plan[$x[1]] = [$x[2], $x[3]];
    }
    if (!isset($plan[$pkg])) {
        return [[], 'Обновления для nginx в репозиториях нет. Нажмите «Проверить обновления»: если в ответе есть ошибка репозитория, дело в ней.'];
    }
    return [$plan, ''];
}

/** Можно ли поставить обратно прежние версии пакетов из плана: они должны быть в репозитории или в кэше apt. */
function nginx_upgrade_back(array $plan): bool
{
    foreach ($plan as $p => $v) {
        run(['apt-cache', 'madison', $p], $mad);
        $inRepo = (bool) preg_match('/\|\s*' . preg_quote($v[0], '/') . '\s*\|/', (string) $mad);
        if (!$inRepo && !glob('/var/cache/apt/archives/' . $p . '_' . str_replace(':', '%3a', $v[0]) . '_*.deb')) {
            return false;
        }
    }
    return true;
}

/**
 * Проверка нынешних настроек новой версией nginx до установки: пакет скачивается и распаковывается во временный каталог,
 * оттуда запускается «nginx -t». Возвращает [true|false|null, текст]; null — проверить не получилось (это не отказ).
 */
function nginx_pretest(string $pkg, string $ver): array
{
    load_sites(false);
    $main = array_keys($GLOBALS['NGX'])[0] ?? '/etc/nginx/nginx.conf';
    foreach (array_keys($GLOBALS['NGX']) as $f) {
        if (preg_match('/^\s*load_module\s/m', (string) @file_get_contents($f))) {
            return [null, 'в настройках подключены отдельные модули nginx (load_module): они собраны под прежнюю версию, новой версией заранее их не проверить'];
        }
    }
    $dir = '/var/lib/dewiar-checks/ngx-pretest-' . bin2hex(random_bytes(6));
    if (!@mkdir($dir, 0700, true)) {
        return [null, 'не удалось создать временный каталог'];
    }
    $p = @proc_open(['apt-get', 'download', "$pkg=$ver"], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, $dir, ['PATH' => (string) getenv('PATH'), 'LC_ALL' => 'C', 'DEBIAN_FRONTEND' => 'noninteractive']);
    $dl = '';
    if (is_resource($p)) {
        $dl = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        proc_close($p);
    }
    $deb = glob("$dir/*.deb")[0] ?? '';
    if ($deb === '' || run(['dpkg-deb', '-x', $deb, "$dir/x"], $o) !== 0) {
        tmp_tree_drop($dir);
        return [null, 'не удалось скачать или распаковать пакет новой версии' . (trim($dl) !== '' ? ': ' . mb_substr(trim($dl), -200) : '')];
    }
    $bin = '';
    foreach (["$dir/x/usr/sbin/nginx", "$dir/x/usr/bin/nginx"] as $b) {
        $bin = $bin === '' && is_file($b) ? $b : $bin;
    }
    if ($bin === '') { // в Ubuntu программа лежит в соседнем пакете: по этому пакету проверить нечем
        tmp_tree_drop($dir);
        return [null, 'в пакете новой версии нет самой программы nginx (она в соседнем пакете)'];
    }
    @chmod($bin, 0755);
    $rc = run([$bin, '-t', '-c', $main], $out);
    run([$bin, '-v'], $vout);
    tmp_tree_drop($dir);
    $name = preg_match('~nginx/(\S+)~', (string) $vout, $vm) ? $vm[1] : $ver;
    return [$rc === 0, $rc === 0 ? "nginx $name принимает нынешние настройки" : "nginx $name НЕ принимает нынешние настройки:\n" . mb_substr(trim((string) $out), 0, 800)];
}

/** Работает ли nginx и на той ли программе, что лежит на диске (после обновления пакета прежняя может остаться в памяти). */
function nginx_running_fresh(): array
{
    $active = run(['systemctl', 'is-active', 'nginx'], $a) === 0 && trim((string) $a) === 'active';
    $stale = false;
    foreach (glob('/proc/[0-9]*/exe') ?: [] as $exe) {
        $t = (string) @readlink($exe);
        if (preg_match('~/nginx( \(deleted\))?$~', $t) && substr($t, -10) === ' (deleted)') {
            $stale = true;
        }
    }
    return [$active, $stale];
}

/**
 * Обновление nginx с проверкой и возвратом: настройки проверяются новой версией до установки, ответы всех сайтов
 * запоминаются, после установки сайты спрашиваются заново; если nginx не работает или сайт стал отвечать хуже,
 * ставится обратно прежняя версия. Файлы настроек пакет не трогает (force-confold).
 */
function nginx_upgrade(): void
{
    if (!which(['apt-get']) || rpm_os()) {
        fail('Обновление nginx кнопкой работает на Debian и Ubuntu.');
    }
    putenv('DEBIAN_FRONTEND=noninteractive');
    [$plan, $why] = nginx_upgrade_plan();
    if (!$plan) {
        fail($why);
    }
    $pkg = pkg_of(which([NGINX_BIN])) ?: 'nginx';
    [$old, $new] = $plan[$pkg];
    $canBack = nginx_upgrade_back($plan);
    echo "Обновление: " . implode(', ', array_map(function ($p, $v) {
        return "$p {$v[0]} → {$v[1]}";
    }, array_keys($plan), $plan)) . ".\n";
    echo $canBack ? "Прежняя версия доступна: если что-то пойдёт не так, панель поставит её обратно.\n"
        : "ВНИМАНИЕ: прежней версии нет ни в репозитории, ни в кэше: поставить её обратно панель не сможет. Проверки ниже выполняются все равно.\n";
    if (run([NGINX_BIN, '-t'], $cur) !== 0) {
        fail("Нынешние настройки nginx не проходят его собственную проверку. Сначала исправьте их, пакет не обновлялся:\n" . mb_substr(trim((string) $cur), 0, 600));
    }
    [$ok, $text] = nginx_pretest($pkg, $new);
    echo $ok === null ? "Заранее проверить настройки новой версией не получилось: $text. Продолжаю с остальными проверками.\n" : "До установки: $text.\n";
    if ($ok === false) {
        fail("ПАКЕТ НЕ ОБНОВЛЯЛСЯ, сервер работает как раньше. Новая версия не запустилась бы с этими настройками: нажмите «Объяснить с ИИ», помощник покажет строку, которую нужно поправить.");
    }
    $before = fw_probe_sites();
    echo 'До обновления: сайтов проверено ' . count($before) . ', отвечают ' . count(array_filter($before, function ($c) {
        return fw_rank((int) $c) === 2;
    })) . ".\n";
    if (!is_dir(CONF_BAK)) {
        mkdir(CONF_BAK, 0700, true);
    }
    $copy = CONF_BAK . '/nginx-before-upgrade-' . date('Ymd-His') . '.tar.gz';
    run(['tar', '-czf', $copy, '-C', '/etc', 'nginx'], $o);
    @chmod($copy, 0600);
    $opts = ['-y', '-o', 'Dpkg::Options::=--force-confold', '-o', 'Dpkg::Options::=--force-confdef'];
    $set = function (int $i) use ($plan): array {
        return array_map(function ($p, $v) use ($i) {
            return "$p={$v[$i]}";
        }, array_keys($plan), $plan);
    };
    $rc = run(array_merge(['apt-get', 'install', '--only-upgrade'], $opts, $set(1)), $out);
    $check = function () use ($before): array { // [причина отказа или '', сколько сайтов хуже]
        [$active, $stale] = nginx_running_fresh();
        if ($active && $stale) { // пакет заменён, а в памяти прежняя программа: запускаем новую
            run(['systemctl', 'restart', 'nginx'], $o);
            sleep(1);
            [$active] = nginx_running_fresh();
        }
        if (!$active) {
            run(['systemctl', 'start', 'nginx'], $o);
            sleep(1);
            [$active] = nginx_running_fresh();
        }
        if (!$active) {
            run([NGINX_BIN, '-t'], $t);
            return ['nginx не запускается: ' . mb_substr(trim((string) $t), 0, 400), 0];
        }
        sleep(2);
        $bad = fw_worse($before, fw_probe_sites(null, microtime(true) + 70));
        if ($bad) {
            sleep(3);
            $bad = fw_worse($before, fw_probe_sites(array_keys($bad), microtime(true) + 40));
        }
        if (!$bad) {
            return ['', 0];
        }
        $lines = [];
        foreach (array_slice($bad, 0, 12, true) as $d => $x) {
            $lines[] = "  $d: было {$x[0]}, стало " . ($x[1] ?: 'нет ответа');
        }
        return ["стали отвечать хуже (" . count($bad) . "):\n" . implode("\n", $lines), count($bad)];
    };
    [$problem] = $rc === 0 ? $check() : ['установка пакета завершилась с ошибкой: ' . mb_substr(trim((string) $out), -500), 0];
    if ($problem === '') {
        run([NGINX_BIN, '-v'], $v);
        echo "\nГОТОВО. nginx обновлён: версия пакета $new" . (preg_match('~nginx/(\S+)~', (string) $v, $vm) ? " (nginx {$vm[1]})" : '') . '. Все ' . count($before)
            . " сайтов отвечают так же, как до обновления.\nКопия прежних настроек: $copy\n";
        exit(0);
    }
    echo "\nПосле обновления: $problem\n";
    if (!$canBack) {
        fail("\nПрежней версии нет в репозитории: вернуть её панель не может. nginx остался на новой версии. Нажмите «Объяснить с ИИ».");
    }
    echo "\nВозвращаю прежнюю версию…\n";
    $rc2 = run(array_merge(['apt-get', 'install', '--allow-downgrades'], $opts, $set(0)), $out2);
    run(['systemctl', 'restart', 'nginx'], $o);
    sleep(1);
    [$problem2] = $check();
    run([NGINX_BIN, '-v'], $v);
    fail("NGINX ВОЗВРАЩЁН на прежнюю версию пакета $old" . ($rc2 === 0 ? '' : ' (установка прежней версии сообщила об ошибке: ' . mb_substr(trim((string) $out2), -300) . ')')
        . ($problem2 === '' ? ', все сайты отвечают как до обновления.' : ".\nНа прежней версии то же самое: $problem2\nЗначит, причина, скорее всего, не в версии nginx, а совпала с обновлением по времени.")
        . "\nНажмите «Объяснить с ИИ»: помощник разберёт, что произошло.");
}


/** Файлы фоновой задачи помощника: отчёт и код завершения. */
function bg_job_files(string $name): array
{
    return ["/var/lib/dewiar-checks/$name.log", "/var/lib/dewiar-checks/$name.rc"];
}

/** Состояние фоновой задачи: идёт ли она, чем закончилась и что успела написать. */
function bg_job_result(string $name): array
{
    [$logF, $rcF] = bg_job_files($name);
    $rc = is_file($rcF) ? trim((string) file_get_contents($rcF)) : '';
    $log = is_file($logF) ? (string) file_get_contents($logF, false, null, 0, 65536) : '';
    $age = is_file($logF) ? time() - (int) filemtime($logF) : -1;
    // «started» без итога дольше 15 минут — задача оборвалась (например, сервер перезагрузили)
    return ['started' => is_file($logF), 'running' => $rc === '' && $age >= 0 && $age < 900, 'rc' => $rc === '' ? null : (int) $rc, 'log' => $log, 'age' => $age];
}

/**
 * Запускает команду помощника отдельной задачей и сразу возвращается. Отчёт пишется в файл и переживает перезапуск nginx,
 * через который может открываться сама панель: окно в браузере спрашивает его, пока задача идёт.
 */
function bg_job_start(string $name, array $args): void
{
    [$logF, $rcF] = bg_job_files($name);
    if (!is_dir(dirname($logF))) {
        mkdir(dirname($logF), 0755, true);
    }
    @unlink($rcF);
    file_put_contents($logF, '');
    chmod($logF, 0600);
    $self = is_file('/usr/local/sbin/dewiar-helper') ? ['/usr/local/sbin/dewiar-helper'] : [PHP_BINARY, $_SERVER['SCRIPT_FILENAME']];
    $job = implode(' ', array_map('escapeshellarg', array_merge($self, $args))) . ' > ' . escapeshellarg($logF) . ' 2>&1; echo $? > ' . escapeshellarg($rcF);
    $ok = which(['systemd-run']) && (run(['systemd-run', '--no-block', '--collect', '--quiet', '--unit', "dewiar-$name-" . time(), 'sh', '-c', $job], $o) === 0
        || run(['systemd-run', '--no-block', '--quiet', '--unit', "dewiar-$name-" . time() . 'b', 'sh', '-c', $job], $o) === 0);
    if (!$ok) {
        run(['sh', '-c', "nohup sh -c " . escapeshellarg($job) . ' >/dev/null 2>&1 &'], $o);
    }
}

function nginx_upgrade_result(): array
{
    return bg_job_result('nginx-upgrade');
}

/** Запускает обновление nginx отдельной задачей и сразу возвращается. Вторая задача, пока идёт первая, не запускается. */
function nginx_upgrade_start(): void
{
    if (!which(['apt-get']) || rpm_os()) {
        fail('Обновление nginx кнопкой работает на Debian и Ubuntu.');
    }
    if (nginx_upgrade_result()['running']) {
        echo "Обновление nginx уже идёт.\n";
        exit(0);
    }
    [$plan, $why] = nginx_upgrade_plan();
    if (!$plan) {
        fail($why);
    }
    bg_job_start('nginx-upgrade', ['nginx-upgrade-run']);
    echo "STARTED\n";
    exit(0);
}

/** Защитная мера: выключить HTTP/2 во всех конфигах nginx (с копиями и откатом). */
function sec_http2_off(): void
{
    load_sites(false);
    $changed = [];
    foreach (array_keys($GLOBALS['NGX']) as $file) {
        $old = (string) @file_get_contents($file);
        $new = preg_replace('/^(\s*listen\s[^;#]*?)\s+http2\b/m', '$1', $old);
        $new = preg_replace('/^(\s*)http2\s+on\s*;/m', '$1http2 off;', (string) $new);
        if ($new !== null && $new !== $old && is_writable($file)) {
            $changed[$file] = $old;
        }
        if (isset($changed[$file])) {
            if (!is_dir(CONF_BAK)) {
                mkdir(CONF_BAK, 0700, true);
            }
            file_put_contents(CONF_BAK . '/' . trim(str_replace('/', '_', $file), '_') . '.' . date('Ymd-His'), $old);
            file_put_contents($file, $new);
        }
    }
    if (!$changed) {
        fail('HTTP/2 в конфигурации nginx не найден, менять нечего.');
    }
    $err = nginx_test_reload();
    if ($err !== null) {
        foreach ($changed as $file => $old) {
            file_put_contents($file, $old);
        }
        nginx_test_reload();
        fail("nginx не принял изменения, все файлы возвращены:\n$err");
    }
    echo 'HTTP/2 выключен в файлах: ', count($changed), ". Сайты работают по HTTP/1.1.\n";
    echo 'Прежние версии файлов сохранены в ', CONF_BAK, ".\n";
    echo "После обновления nginx HTTP/2 можно вернуть в редакторе конфигурации.\n";
    exit(0);
}

function sec_apache_http2_off(): void
{
    if (!which(['a2dismod'])) {
        fail('На этом сервере модуль отключается вручную: закомментируйте строку LoadModule http2_module и перезапустите Apache.');
    }
    run(['a2dismod', '-f', 'http2'], $out);
    echo trim((string) $out), "\n";
    $ctl = which(['apache2ctl', 'apachectl']);
    if ($ctl && run([$ctl, '-t'], $t) !== 0) {
        run(['a2enmod', 'http2'], $o);
        fail("Apache не принял конфигурацию без модуля, модуль возвращён:\n$t");
    }
    $rc = run(['systemctl', 'restart', 'apache2'], $out);
    echo $rc === 0 ? "Модуль HTTP/2 в Apache отключён, служба перезапущена.\n" : "Не удалось перезапустить Apache:\n$out\n";
    exit($rc === 0 ? 0 : 1);
}

/* ---------- Резервные копии по расписанию ---------- */

const AUTO_DIR   = '/var/backups/dewiar-panel/auto';
const BACKUP_CFG = '/etc/dewiar-panel/backup.json';
const UNIT_DIR   = '/etc/systemd/system';
const SET_RE     = '/^\d{8}-\d{4}$/';
const BFILE_RE   = '/^(site|db)-[A-Za-z0-9_.\-]{1,100}\.(tar|sql)\.gz$/';

function backup_cfg(): array
{
    $c = json_decode((string) @file_get_contents(BACKUP_CFG), true);
    return (is_array($c) ? $c : []) + ['enabled' => false, 'hour' => 3, 'keep_days' => 7, 'files' => true, 'db' => true];
}

function backup_config_save(): void
{
    $in = json_decode((string) stream_get_contents(STDIN), true) ?: [];
    $c = ['enabled' => !empty($in['enabled']), 'hour' => max(0, min(23, (int) ($in['hour'] ?? 3))),
        'keep_days' => max(1, min(90, (int) ($in['keep_days'] ?? 7))), 'files' => !empty($in['files']), 'db' => !empty($in['db'])];
    if (!$c['files'] && !$c['db']) {
        fail('Выберите, что сохранять: файлы сайтов, базы данных или и то и другое.');
    }
    file_put_contents(BACKUP_CFG, json_encode($c));
    file_put_contents(UNIT_DIR . '/dewiar-backup.timer', "[Unit]\nDescription=Dewiar Server Panel: резервные копии по расписанию\n\n[Timer]\nOnCalendar=*-*-* "
        . sprintf('%02d', $c['hour']) . ":10:00\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n");
    run(['systemctl', 'daemon-reload'], $o);
    run(['systemctl', $c['enabled'] ? 'enable' : 'disable', '--now', 'dewiar-backup.timer'], $o);
    echo $c['enabled'] ? 'Расписание включено: каждый день в ' . sprintf('%02d', $c['hour']) . ":10, копии хранятся {$c['keep_days']} дн.\n" : "Расписание выключено. Готовые копии сохранены.\n";
    exit(0);
}

function mysqldump_to(string $name, string $path, ?string &$err): bool
{
    $bin = which(['mariadb-dump', 'mysqldump']);
    if (!$bin) {
        $err = 'mysqldump не найден';
        return false;
    }
    $p = proc_open([$bin, '--single-transaction', '--quick', '--routines', '--triggers', '--events', $name],
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', $path, 'w'], 2 => ['pipe', 'w']], $pipes);
    $err = is_resource($p) ? trim((string) stream_get_contents($pipes[2])) : 'не удалось запустить';
    if ((is_resource($p) ? proc_close($p) : 127) !== 0 || run(['gzip', '-f', $path], $o) !== 0) {
        @unlink($path);
        return false;
    }
    chmod($path . '.gz', 0600);
    return true;
}

function db_names_soft(): array
{
    $bin = which(['mariadb', 'mysql']);
    if (!$bin || run([$bin, '-N', '-B', '-e', 'SHOW DATABASES'], $out) !== 0) {
        return [];
    }
    return array_values(array_filter(array_map('trim', explode("\n", (string) $out)), function ($n) {
        return preg_match(DB_RE, $n) && !in_array($n, ['information_schema', 'performance_schema', 'mysql', 'sys'], true);
    }));
}

/**
 * Сколько места копия может занять, не навредив серверу. Ниже этой границы копия останавливается сама:
 * 8% диска, но не меньше 5 ГБ. Считается место, доступное обычным программам: у корневого раздела есть ещё запас
 * для root, и помощник (он работает от root) мог бы занять и его. Тогда сайтам, базам и самой панели стало бы
 * некуда писать: именно так копия на 407 ГБ однажды остановила сервер.
 */
function backup_room(): float
{
    $total = (float) @disk_total_space(AUTO_DIR);
    $floor = max(0.08 * $total, 5 * 1073741824.0);
    $more = getenv('DEWIAR_BACKUP_FLOOR'); // для проверки на стенде: границу можно только поднять, не опустить
    if ($more !== false && ctype_digit((string) $more)) {
        $floor = max($floor, (float) $more);
    }
    return (float) @disk_free_space(AUTO_DIR) - $floor;
}

function backup_gb(float $bytes): string
{
    return number_format(max(0, $bytes) / 1073741824, 1, ',', ' ') . ' ГБ';
}

/**
 * Упаковывает каталог и следит за свободным местом, пока идёт упаковка. Возвращает '' при успехе, 'space', если
 * место подошло к границе (недописанный архив удаляется), или текст ошибки tar.
 */
function backup_tar(array $cmd, string $out): string
{
    $p = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($p)) {
        return 'не удалось запустить tar';
    }
    stream_set_blocking($pipes[2], false);
    $err = '';
    while (true) {
        $err = mb_substr($err . (string) stream_get_contents($pipes[2]), -2000);
        $st = proc_get_status($p);
        if (!$st['running']) {
            $rc = (int) $st['exitcode'];
            break;
        }
        if (backup_room() <= 0) {
            proc_terminate($p, 15);
            usleep(400000);
            proc_terminate($p, 9);
            proc_close($p);
            @unlink($out);
            return 'space';
        }
        usleep(400000);
    }
    fclose($pipes[2]);
    proc_close($p);
    if ($rc > 1) {
        @unlink($out);
        return trim($err) !== '' ? trim($err) : "tar завершился с кодом $rc";
    }
    return '';
}

/** Размер каталога в байтах; null, если посчитать не удалось или это заняло больше десяти минут. */
function backup_du(string $dir): ?float
{
    $rc = run(['timeout', '600', 'du', '-sk', '-x', $dir], $o);
    return $rc <= 1 && preg_match('/^(\d+)/', trim((string) $o), $m) ? (float) $m[1] * 1024 : null;
}

function backup_run(): void
{
    $c = backup_cfg();
    if (!is_dir(AUTO_DIR)) {
        mkdir(AUTO_DIR, 0700, true);
    }
    if (backup_room() <= 0) {
        fail('На диске слишком мало свободного места, копия не создана. Удалите старые копии или освободите место.');
    }
    $dir = AUTO_DIR . '/' . date('Ymd-Hi');
    @mkdir($dir, 0700);
    $log = ['Начало: ' . date('d.m.Y H:i:s')];
    $full = false; // место подошло к границе: дальше ничего не пишем
    if ($c['db']) { // базы идут первыми: они маленькие и самые ценные, место под них должно найтись всегда
        foreach (db_names_soft() as $name) {
            if (backup_room() <= 0) {
                $full = true;
                $log[] = "ОШИБКА  база $name: не сохранена, на диске не осталось безопасного запаса места";
                continue;
            }
            $log[] = mysqldump_to($name, "$dir/db-$name.sql", $err)
                ? "готово  база $name (" . number_format(filesize("$dir/db-$name.sql.gz") / 1048576, 1, ',', ' ') . ' МБ)'
                : "ОШИБКА  база $name: $err";
        }
    }
    if ($c['files']) {
        $seen = [];
        $sites = load_sites(false);
        $roots = []; // каталог → домен: нужно, чтобы не упаковывать вложенные сайты дважды
        foreach ($sites as $s) {
            $r = $s['root'] ? realpath($s['root']) : false;
            if ($r && is_dir($r) && !isset($roots[$r])) {
                $roots[$r] = (string) $s['domain'];
            }
        }
        // Оценка до начала: сколько занимают файлы сайтов. Вложенные каталоги считаются один раз.
        $raw = 0.0;
        $known = true;
        foreach (array_keys($roots) as $r) {
            $inside = false;
            foreach (array_keys($roots) as $other) {
                $inside = $inside || ($other !== $r && strpos($r, $other . '/') === 0);
            }
            if (!$inside && substr_count($r, '/') >= 2) {
                $b = backup_du($r);
                $known = $known && $b !== null;
                $raw += (float) $b;
            }
        }
        $room = backup_room();
        if ($known && $raw * 0.35 > $room) { // даже при хорошем сжатии не поместится: не начинаем
            $log[] = 'ОШИБКА  файлы сайтов: занимают ' . backup_gb($raw) . ', а под копию на этом диске можно отдать ' . backup_gb($room)
                . '. Копия файлов не создана. Настройте копии во внешнее хранилище на другом диске или освободите место.';
            $full = true;
        } elseif ($known && $raw > $room) {
            $log[] = 'внимание: файлы сайтов занимают ' . backup_gb($raw) . ', под копию можно отдать ' . backup_gb($room) . '. Поместится ли копия, зависит от сжатия; если место подойдёт к концу, копия остановится сама.';
        }
        foreach ($sites as $s) {
            $root = $s['root'] ? realpath($s['root']) : false;
            if ($full || !$root || !is_dir($root) || substr_count($root, '/') < 2 || isset($seen[$root])) {
                continue;
            }
            $seen[$root] = true;
            // Каталог другого сайта внутри этого (например, поддомен в подпапке) в этот архив не кладём:
            // у того сайта свой архив, а иначе одни и те же файлы упаковывались бы дважды.
            $skip = [];
            $inner = [];
            foreach ($roots as $r => $dom) {
                if ($r !== $root && strpos($r, $root . '/') === 0) {
                    $skip[] = '--exclude=' . basename($root) . substr($r, strlen($root));
                    $inner[] = $dom;
                }
            }
            $out = "$dir/site-{$s['domain']}.tar.gz";
            $res = backup_tar(array_merge(['tar', '-czf', $out, '--warning=no-file-changed', '--anchored'], $skip, ['-C', dirname($root), basename($root)]), $out);
            if ($res === 'space') {
                $full = true;
                $log[] = "ОШИБКА  сайт {$s['domain']}: копия остановлена, на диске заканчивалось место. Недописанный архив удалён, остальные сайты не копировались. "
                    . 'Серверу оставлен запас: сайты и базы работают как раньше.';
            } elseif ($res !== '') {
                $log[] = "ОШИБКА  сайт {$s['domain']}: " . mb_substr($res, -300);
            } else {
                chmod($out, 0600);
                $log[] = "готово  сайт {$s['domain']} (" . number_format(filesize($out) / 1048576, 1, ',', ' ') . ' МБ)'
                    . ($inner ? ', без каталогов вложенных сайтов (у них свои архивы): ' . implode(', ', $inner) : '');
            }
        }
    }
    $limit = time() - $c['keep_days'] * 86400;
    foreach (scandir(AUTO_DIR) as $d) {
        if (preg_match(SET_RE, $d) && filemtime(AUTO_DIR . "/$d") < $limit) {
            run(['rm', '-rf', AUTO_DIR . "/$d"], $o);
            $log[] = "удалена старая копия $d";
        }
    }
    $log = array_merge($log, remote_upload_set($dir, (int) $c['keep_days']));
    $log[] = 'Конец: ' . date('d.m.Y H:i:s');
    file_put_contents("$dir/run.log", implode("\n", $log) . "\n");
    echo implode("\n", $log), "\n";
    exit(0);
}

/**
 * Конец журнала одного сайта: посещения (access) или ошибки (error). Владельцу сайта ($strict) журнал показывается,
 * только если он принадлежит одному этому сайту: в общем журнале видны запросы к чужим сайтам.
 */
function site_log(string $domain, string $kind, bool $strict): void
{
    $sites = load_sites(false);
    if (!isset($sites[$domain])) {
        fail('Такого сайта нет в настройках nginx.');
    }
    $key = $kind === 'error' ? 'error_log' : 'access_log';
    $path = (string) ($sites[$domain][$key] ?? '');
    $out = ['kind' => $kind === 'error' ? 'error' : 'access', 'path' => '', 'text' => '', 'note' => '', 'time' => 0, 'size' => 0];
    $users = 0;
    foreach ($sites as $s) {
        $users += $path !== '' && ($s[$key] ?? '') === $path ? 1 : 0;
    }
    $real = $path !== '' && $path[0] === '/' ? realpath($path) : false;
    if ($real === false || !is_file($real) || strpos($real, '/var/log/') !== 0) {
        $out['note'] = $kind === 'error' ? 'У сайта нет отдельного журнала ошибок: ошибки nginx пишет в общий журнал сервера.' : 'Журнал посещений этого сайта не найден: в настройках сайта он не задан или ещё не создан.';
    } elseif ($strict && ($users > 1 || preg_match('~^/var/log/nginx/(access|error)\.log$~', $real))) {
        $out['note'] = 'Этот журнал общий с другими сайтами сервера, поэтому здесь он не показывается. Попросите администратора завести сайту отдельный журнал.';
    } else {
        run(['tail', '-n', '200', $real], $text);
        $out = ['path' => $real, 'text' => mb_substr((string) $text, -200000), 'time' => (int) filemtime($real), 'size' => (int) filesize($real)] + $out;
    }
    echo json_encode($out, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
}

/** Копия файлов одного сайта прямо сейчас: отдельный набор с одним архивом. Не чаще раза в 10 минут на сайт. */
function backup_site(string $domain): void
{
    $sites = load_sites(false);
    $root = isset($sites[$domain]) && $sites[$domain]['root'] ? realpath($sites[$domain]['root']) : false;
    if (!$root || !is_dir($root) || substr_count($root, '/') < 2) {
        fail('У этого сайта нет каталога с файлами: копировать нечего.');
    }
    if (!is_dir(AUTO_DIR)) {
        mkdir(AUTO_DIR, 0700, true);
    }
    $total = (float) disk_total_space(AUTO_DIR);
    if ($total > 0 && disk_free_space(AUTO_DIR) / $total < 0.05) {
        fail('На диске меньше 5% свободного места, копия не создана.');
    }
    $name = "site-$domain.tar.gz";
    if (!preg_match(BFILE_RE, $name)) {
        fail('У сайта необычное имя: копию создаёт только администратор, вместе с остальными.');
    }
    foreach (scandir(AUTO_DIR) as $d) {
        if (preg_match(SET_RE, $d) && is_file(AUTO_DIR . "/$d/$name") && filemtime(AUTO_DIR . "/$d/$name") > time() - 600) {
            fail('Копия этого сайта создана меньше 10 минут назад. Скачайте её или повторите позже.');
        }
    }
    $dir = AUTO_DIR . '/' . date('Ymd-Hi');
    $log = ['Начало: ' . date('d.m.Y H:i:s'), "Копия одного сайта: $domain"];
    if (is_dir($dir)) { // в эту же минуту уже создан набор: готовый дополняем, а создающийся не трогаем
        $was = (string) @file_get_contents("$dir/run.log");
        if (strpos($was, 'Конец:') === false || is_file("$dir/$name")) {
            fail('Прямо сейчас создаётся другая копия. Повторите через минуту.');
        }
        $log = array_merge(array_filter(explode("\n", trim($was)), function ($l) {
            return strpos($l, 'Конец:') !== 0;
        }), ["Копия одного сайта: $domain"]);
    } else {
        mkdir($dir, 0700);
    }
    $res = backup_room() <= 0 ? 'space' : backup_tar(['tar', '-czf', "$dir/$name", '--warning=no-file-changed', '-C', dirname($root), basename($root)], "$dir/$name");
    if ($res !== '') {
        @unlink("$dir/$name");
        @rmdir($dir); // удалится, только если набор был создан сейчас и пуст
        fail($res === 'space' ? "Копия сайта $domain не создана: на диске заканчивалось место. Недописанный архив удалён, серверу оставлен запас."
            : "Не удалось создать копию сайта $domain:\n" . mb_substr($res, -300));
    }
    chmod("$dir/$name", 0600);
    $mb = number_format(filesize("$dir/$name") / 1048576, 1, ',', ' ');
    $log[] = "готово  сайт $domain ($mb МБ)";
    $log[] = 'Конец: ' . date('d.m.Y H:i:s');
    file_put_contents("$dir/run.log", implode("\n", $log) . "\n");
    echo "Копия сайта $domain готова: $mb МБ. Она появилась в списке ниже, оттуда её можно скачать.\n";
}

function backups_list(): array
{
    $sets = [];
    foreach (is_dir(AUTO_DIR) ? scandir(AUTO_DIR) : [] as $d) {
        if (!preg_match(SET_RE, $d)) {
            continue;
        }
        $files = [];
        $size = 0;
        foreach (scandir(AUTO_DIR . "/$d") as $f) {
            if (preg_match(BFILE_RE, $f)) {
                $sz = filesize(AUTO_DIR . "/$d/$f");
                $files[] = ['name' => $f, 'size' => $sz];
                $size += $sz;
            }
        }
        $log = (string) @file_get_contents(AUTO_DIR . "/$d/run.log");
        $sets[] = ['id' => $d, 'time' => filemtime(AUTO_DIR . "/$d"), 'size' => $size, 'files' => $files,
            'errors' => substr_count($log, 'ОШИБКА'), 'done' => strpos($log, 'Конец:') !== false];
    }
    usort($sets, function ($a, $b) {
        return strcmp($b['id'], $a['id']);
    });
    run(['systemctl', 'is-active', 'dewiar-backup.service'], $act);
    return ['cfg' => backup_cfg(), 'sets' => $sets, 'running' => trim((string) $act) === 'activating',
        'free' => (float) @disk_free_space(is_dir(AUTO_DIR) ? AUTO_DIR : '/')];
}

function backup_path(string $id, string $file): string
{
    if (!preg_match(SET_RE, $id) || !preg_match(BFILE_RE, $file) || !is_file(AUTO_DIR . "/$id/$file")) {
        fail('Файл резервной копии не найден');
    }
    return AUTO_DIR . "/$id/$file";
}

/** Восстановление базы из дампа. Источник: "dump:ФАЙЛ" (ручной дамп) или "auto:НАБОР/ФАЙЛ". */
function db_restore(string $spec): void
{
    if (preg_match('~^dump:([^/]+)$~', $spec, $m) && preg_match('/^(.+)-\d{8}-\d{6}\.sql\.gz$/', $m[1], $n)) {
        $path = dump_path($m[1]);
        $db = $n[1];
    } elseif (preg_match('~^auto:([^/]+)/(db-(.+)\.sql\.gz)$~', $spec, $m)) {
        $path = backup_path($m[1], $m[2]);
        $db = $m[3];
    } else {
        fail('Неизвестный источник для восстановления');
    }
    if (!preg_match(DB_RE, $db) || !in_array($db, db_names_soft(), true)) {
        fail("База $db на сервере не найдена. Создайте пустую базу с этим именем и повторите.");
    }
    if (!is_dir(DUMP_DIR)) {
        mkdir(DUMP_DIR, 0700, true);
    }
    $pre = DUMP_DIR . "/$db-" . date('Ymd-His') . '.sql';
    if (!mysqldump_to($db, $pre, $err)) {
        fail("Не удалось сохранить текущее состояние базы, восстановление отменено:\n$err");
    }
    echo 'Текущее состояние сохранено: ', basename($pre), ".gz\n";
    $rc = run(['bash', '-c', 'set -o pipefail; gzip -dc "$1" | "$2" "$3"', 'restore', $path, (string) which(['mariadb', 'mysql']), $db], $out);
    if ($rc !== 0) {
        fail("Восстановление завершилось с ошибкой:\n$out\nВернуть прежнее состояние можно из дампа " . basename($pre) . '.gz');
    }
    echo "База $db восстановлена из копии.\n";
    exit(0);
}

/* ---------- Планировщик (cron) ---------- */

const CRON_FILE = '/etc/cron.d/dewiar-panel';
const CRON_DIRS = ['/etc/cron.d', '/var/spool/cron/crontabs', '/var/spool/cron'];

function cron_read(): array
{
    $jobs = [];
    $meta = null;
    foreach (@file(CRON_FILE, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        if (preg_match('/^# dewiar:([a-f0-9]{8}):(.*)$/', $line, $m)) {
            $meta = [$m[1], (string) base64_decode($m[2])];
        } elseif ($meta && preg_match('/^(\S+\s+\S+\s+\S+\s+\S+\s+\S+|@\w+)\s+(\S+)\s+(.+)$/', $line, $m)) {
            $jobs[] = ['id' => $meta[0], 'comment' => $meta[1], 'schedule' => $m[1], 'user' => $m[2], 'command' => $m[3]];
            $meta = null;
        }
    }
    return $jobs;
}

function cron_write(array $jobs): void
{
    $t = "# Dewiar Server Panel. Файл управляется панелью, вручную не редактируйте.\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n";
    foreach ($jobs as $j) {
        $t .= '# dewiar:' . $j['id'] . ':' . base64_encode($j['comment']) . "\n{$j['schedule']} {$j['user']} {$j['command']}\n";
    }
    file_put_contents(CRON_FILE, $t);
    chmod(CRON_FILE, 0644);
}

function cron_list(): array
{
    $other = [];
    $files = is_file('/etc/crontab') ? ['/etc/crontab'] : [];
    foreach (CRON_DIRS as $d) {
        foreach (is_dir($d) ? scandir($d) : [] as $f) {
            if ($f[0] !== '.' && is_file("$d/$f") && "$d/$f" !== CRON_FILE) {
                $files[] = "$d/$f";
            }
        }
    }
    foreach (array_unique($files) as $f) {
        foreach (@file($f, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $line = trim($line);
            if ($line !== '' && $line[0] !== '#' && !preg_match('/^[A-Z_]+\s*=/', $line)) {
                $other[] = ['source' => $f, 'line' => $line];
            }
        }
    }
    $users = ['root'];
    foreach (@file('/etc/passwd', FILE_IGNORE_NEW_LINES) ?: [] as $l) {
        $c = explode(':', $l);
        if (count($c) >= 7 && (int) $c[2] >= 1000 && $c[0] !== 'nobody') {
            $users[] = $c[0];
        }
    }
    foreach (['www-data', 'nginx'] as $u) {
        if (function_exists('posix_getpwnam') && posix_getpwnam($u)) {
            $users[] = $u;
        }
    }
    return ['own' => cron_read(), 'other' => array_slice($other, 0, 300), 'personal' => cron_personal(), 'users' => array_values(array_unique($users))];
}

const CRON_OFF_MARK = '#dewiar-off ';

/** Каталог личных расписаний пользователей (тех, что правят командой crontab -e): Debian и Ubuntu либо RHEL. */
function cron_spool(): ?string
{
    foreach (['/var/spool/cron/crontabs', '/var/spool/cron'] as $d) {
        if (is_dir($d)) {
            return $d;
        }
    }
    return null;
}

/** Задание из строки расписания: [команда, ключ строки]. Пустой массив для комментария, пустой строки и переменной. */
function cron_line_job(string $line): array
{
    $line = trim($line);
    if ($line === '' || $line[0] === '#' || preg_match('/^[A-Za-z_]+\s*=/', $line)) {
        return [];
    }
    return [preg_match('/^(?:@\w+|(?:\S+\s+){5})\s*(.+)$/', $line, $m) ? trim($m[1]) : $line, substr(md5($line), 0, 12)];
}

/** Личные расписания пользователей: задания работающие и отключённые панелью. */
function cron_personal(): array
{
    $out = [];
    $d = cron_spool();
    foreach ($d ? (scandir($d) ?: []) : [] as $u) {
        if ($u[0] === '.' || !is_file("$d/$u") || !preg_match('/^[a-z_][a-z0-9_.-]*$/i', $u)) {
            continue;
        }
        foreach (@file("$d/$u", FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $line = trim($line);
            $off = strpos($line, CRON_OFF_MARK) === 0;
            $job = $off ? trim(substr($line, strlen(CRON_OFF_MARK))) : $line;
            if ($j = cron_line_job($job)) {
                $out[] = ['user' => $u, 'line' => $job, 'cmd' => $j[0], 'off' => $off, 'key' => $j[1]];
            }
        }
    }
    return array_slice($out, 0, 400);
}

/**
 * Отключает или снова включает задание в личном расписании пользователя. Строка не удаляется: ей ставится пометка
 * «#dewiar-off», и планировщик перестаёт её выполнять. Остальные строки расписания не меняются.
 */
function cron_personal_set(string $arg, bool $on): void
{
    if (!preg_match('/^([a-z_][a-z0-9_.-]*):([a-f0-9]{12})$/i', $arg, $m) || !which(['crontab'])) {
        fail('Задание не найдено.');
    }
    [, $user, $key] = $m;
    if (run(['crontab', '-u', $user, '-l'], $cur) !== 0) {
        fail("У пользователя $user нет личного расписания.");
    }
    $lines = explode("\n", rtrim((string) $cur, "\n"));
    $hit = '';
    foreach ($lines as $i => $line) {
        $t = trim($line);
        $isOff = strpos($t, CRON_OFF_MARK) === 0;
        $job = $isOff ? trim(substr($t, strlen(CRON_OFF_MARK))) : $t;
        $j = cron_line_job($job);
        if ($j && $j[1] === $key && $isOff === $on) { // включаем отключённую, отключаем работающую
            $lines[$i] = $on ? $job : CRON_OFF_MARK . $job;
            $hit = $job;
        }
    }
    if ($hit === '') {
        fail($on ? 'Отключённого задания с такой строкой в расписании нет: возможно, его уже включили или удалили.' : 'Такого задания в расписании уже нет: возможно, его отключили или удалили. Обновите страницу.');
    }
    $tmp = (string) tempnam('/tmp', 'dwcron');
    file_put_contents($tmp, implode("\n", $lines) . "\n");
    $rc = run(['crontab', '-u', $user, $tmp], $o);
    unlink($tmp);
    if ($rc !== 0) {
        fail("Планировщик не принял изменённое расписание, всё осталось как было:\n" . trim((string) $o));
    }
    echo $on ? "Задание пользователя $user снова включено:\n$hit\n"
        : "Задание пользователя $user отключено и больше не запускается:\n$hit\n\nСтрока осталась в его расписании с пометкой «#dewiar-off». Включить снова: «Сервер» → «Планировщик» → «Личные расписания пользователей».\n";
    exit(0);
}

function cron_add(): void
{
    $in = json_decode((string) stream_get_contents(STDIN), true) ?: [];
    $sch = trim((string) ($in['schedule'] ?? ''));
    $user = trim((string) ($in['user'] ?? ''));
    $cmd = trim((string) ($in['command'] ?? ''));
    $comment = trim(preg_replace('/[\r\n]+/', ' ', (string) ($in['comment'] ?? '')));
    if (!preg_match('/^(@(hourly|daily|weekly|monthly|reboot)|([0-9*\/,\-]+\s+){4}[0-9*\/,\-]+)$/', $sch)) {
        fail('Расписание должно состоять из пяти полей cron, например: */5 * * * *  или @daily');
    }
    if (!preg_match('/^[a-z_][a-z0-9_\-]{0,31}$/', $user) || !function_exists('posix_getpwnam') || !posix_getpwnam($user)) {
        fail('Пользователь не найден на сервере');
    }
    if ($cmd === '' || strlen($cmd) > 1000 || preg_match('/[\r\n\0]/', $cmd)) {
        fail('Команда должна быть в одну строку, не длиннее 1000 символов');
    }
    $jobs = cron_read();
    $jobs[] = ['id' => bin2hex(random_bytes(4)), 'comment' => mb_substr($comment, 0, 120), 'schedule' => preg_replace('/\s+/', ' ', $sch), 'user' => $user, 'command' => $cmd];
    cron_write($jobs);
    echo "Задание добавлено. Cron подхватит его в течение минуты.\n";
    exit(0);
}

function cron_delete(string $id): void
{
    $jobs = cron_read();
    $left = array_values(array_filter($jobs, function ($j) use ($id) {
        return $j['id'] !== $id;
    }));
    if (count($left) === count($jobs)) {
        fail('Задание не найдено');
    }
    cron_write($left);
    echo "Задание удалено.\n";
    exit(0);
}

/* ---------- FTP-аккаунты (ProFTPD, файл виртуальных пользователей) ---------- */

const FTP_PASSWD = '/etc/dewiar-panel/ftpd.passwd';
const FTP_CONF   = '/etc/proftpd/proftpd.conf';
const FTP_SNIP   = '/etc/proftpd/conf.d/dewiar-panel.conf';

function pftp_read(): array
{
    $acc = [];
    foreach (@file(FTP_PASSWD, FILE_IGNORE_NEW_LINES) ?: [] as $l) {
        $c = explode(':', $l);
        if (count($c) >= 7) {
            $acc[$c[0]] = $c;
        }
    }
    return $acc;
}

function pftp_write(array $acc): void
{
    $t = '';
    foreach ($acc as $c) {
        $t .= implode(':', $c) . "\n";
    }
    file_put_contents(FTP_PASSWD, $t);
    chmod(FTP_PASSWD, 0600);
}

function pftp_info(): array
{
    $server = which(['proftpd']) ? 'proftpd' : (which(['vsftpd']) ? 'vsftpd' : (which(['pure-ftpd']) ? 'pure-ftpd' : null));
    $conf = (string) @file_get_contents(FTP_CONF);
    $acc = [];
    foreach (pftp_read() as $c) {
        $acc[] = ['login' => $c[0], 'home' => $c[5]];
    }
    $sites = [];
    foreach (load_sites(false) as $s) {
        if ($s['root'] && is_dir($s['root'])) {
            $sites[] = ['domain' => $s['domain'], 'root' => $s['root']];
        }
    }
    return ['server' => $server, 'confd' => (bool) preg_match('~^\s*Include\s+' . preg_quote(dirname(FTP_SNIP), '~') . '~mi', $conf),
        'accounts' => $acc, 'sites' => $sites];
}

function pftp_apply(): void
{
    if (!is_file(FTP_SNIP)) {
        file_put_contents(FTP_SNIP, "# Dewiar Server Panel: FTP-аккаунты, созданные в панели\nAuthUserFile " . FTP_PASSWD . "\nDefaultRoot ~\n");
        if (run(['proftpd', '-t'], $out) !== 0) {
            unlink(FTP_SNIP);
            fail("ProFTPD не принял настройки, изменения отменены:\n$out");
        }
    }
    run(['systemctl', 'reload', 'proftpd'], $o) === 0 || run(['systemctl', 'restart', 'proftpd'], $o);
}

function pftp_check_pass(string $pass): string
{
    if (strlen($pass) < 10 || strlen($pass) > 100 || preg_match('/[\r\n:]/', $pass)) {
        fail('Пароль должен быть от 10 символов и не содержать двоеточий');
    }
    return crypt($pass, '$6$' . substr(strtr(base64_encode(random_bytes(12)), '+', '.'), 0, 16) . '$');
}

function pftp_add(): void
{
    $in = json_decode((string) stream_get_contents(STDIN), true) ?: [];
    $info = pftp_info();
    if ($info['server'] !== 'proftpd' || !$info['confd']) {
        fail('Создание аккаунтов поддерживается для ProFTPD с подключённым каталогом ' . dirname(FTP_SNIP) . '.');
    }
    $login = strtolower(trim((string) ($in['login'] ?? '')));
    if (!preg_match('/^[a-z][a-z0-9_\-]{2,31}$/', $login)) {
        fail('Логин: латинские буквы, цифры, дефис и подчёркивание, от 3 до 32 символов, начинается с буквы');
    }
    $acc = pftp_read();
    if (isset($acc[$login]) || (function_exists('posix_getpwnam') && posix_getpwnam($login))) {
        fail('Такой логин уже занят');
    }
    $root = null;
    foreach ($info['sites'] as $s) {
        if ($s['domain'] === ($in['domain'] ?? '')) {
            $root = realpath($s['root']);
        }
    }
    if (!$root) {
        fail('Выберите сайт из списка');
    }
    $uid = fileowner($root);
    $gid = filegroup($root);
    if ($uid === 0) {
        fail('Каталог сайта принадлежит root. FTP-доступ к такому каталогу не выдаётся: смените владельца каталога.');
    }
    $hash = pftp_check_pass((string) ($in['password'] ?? ''));
    $shells = array_filter(array_map('trim', @file('/etc/shells') ?: []), function ($l) {
        return $l !== '' && $l[0] === '/';
    });
    $acc[$login] = [$login, $hash, $uid, $gid, '', $root, in_array('/bin/bash', $shells, true) ? '/bin/bash' : (reset($shells) ?: '/bin/sh')];
    pftp_write($acc);
    pftp_apply();
    echo "FTP-аккаунт $login создан. Доступ ограничен каталогом $root.\n";
    exit(0);
}

function pftp_passwd(): void
{
    $in = json_decode((string) stream_get_contents(STDIN), true) ?: [];
    $acc = pftp_read();
    $login = (string) ($in['login'] ?? '');
    if (!isset($acc[$login])) {
        fail('Аккаунт не найден');
    }
    $acc[$login][1] = pftp_check_pass((string) ($in['password'] ?? ''));
    pftp_write($acc);
    echo "Пароль для $login изменён.\n";
    exit(0);
}

function pftp_delete(string $login): void
{
    $acc = pftp_read();
    if (!isset($acc[$login])) {
        fail('Аккаунт не найден');
    }
    unset($acc[$login]);
    pftp_write($acc);
    echo "FTP-аккаунт $login удалён. Файлы сайта не затронуты.\n";
    exit(0);
}

/* ---------- Почта: состояние, очередь, список ящиков ---------- */

function mail_info(): array
{
    $exim = which(['exim4', 'exim']);
    $r = ['mta' => $exim ? 'exim' : (which(['postqueue']) ? 'postfix' : null), 'queue' => 0, 'frozen' => 0, 'lines' => [], 'mailboxes' => null, 'dovecot' => which(['doveadm']) !== null];
    if ($exim) {
        run([$exim, '-bpc'], $o);
        $r['queue'] = (int) trim((string) $o);
        if ($r['queue'] > 0) {
            run([$exim, '-bp'], $o);
            $r['frozen'] = substr_count((string) $o, '*** frozen ***');
            $r['lines'] = array_slice(array_values(array_filter(explode("\n", (string) $o), 'strlen')), 0, 40);
            $r += mail_diagnose((string) $o, $exim);
            if ($r['frozen'] > 0) {
                $r['dissect'] = mail_dissect((string) $o, $exim);
            }
        }
    } elseif ($r['mta'] === 'postfix') {
        run(['postqueue', '-p'], $o);
        $lines = array_values(array_filter(explode("\n", (string) $o), 'strlen'));
        $r['queue'] = preg_match('/in (\d+) Request/', (string) end($lines), $m) ? (int) $m[1] : 0;
        $r['lines'] = array_slice($lines, 0, 80);
    }
    if ($r['dovecot'] && run(['doveadm', 'user', '*'], $o) === 0) {
        $r['mailboxes'] = array_slice(array_values(array_filter(array_map('trim', explode("\n", (string) $o)), function ($l) {
            return (bool) preg_match('/^[^\s@]+@[^\s@]+$/', $l);
        })), 0, 500);
    }
    return $r;
}

/** Разбор очереди Exim: кому и от кого письма, темы нескольких писем, вывод простыми словами. */
function mail_diagnose(string $queue, string $exim): array
{
    $rcpt = [];
    $from = [];
    $ids = [];
    $local = 0;
    $total = 0;
    $host = strtolower((string) gethostname());
    foreach (explode("\n", $queue) as $line) {
        if (preg_match('/^\s*\S+\s+\S+\s+([A-Za-z0-9\-]{16,30})\s+<([^>]*)>/', $line, $m)) {
            $from[$m[2] === '' ? '(служебное уведомление)' : $m[2]] = ($from[$m[2] === '' ? '(служебное уведомление)' : $m[2]] ?? 0) + 1;
            if (count($ids) < 3) {
                $ids[] = $m[1];
            }
        } elseif (preg_match('/^\s+(\S+@\S+)\s*$/', $line, $m)) {
            $total++;
            $rcpt[$m[1]] = ($rcpt[$m[1]] ?? 0) + 1;
            $dom = strtolower(substr((string) strrchr($m[1], '@'), 1));
            if ($dom === $host || $dom === 'localhost' || strpos($dom, '.') === false) {
                $local++;
            }
        }
    }
    $subjects = [];
    foreach ($ids as $id) {
        run([$exim, '-Mvh', $id], $h);
        if (preg_match('/^\d+\s+Subject:\s*(.+)$/mi', (string) $h, $m)) {
            $subjects[] = mb_substr(trim($m[1]), 0, 160);
        }
    }
    $cron = (bool) array_filter($subjects, function ($s) {
        return stripos($s, 'cron') !== false;
    });
    $kind = 'other';
    if ($total > 0 && $local / $total > 0.8) {
        $kind = 'local';
    } elseif ($total >= 200 && count($rcpt) > $total * 0.7) {
        $kind = 'spam';
    }
    run(['grep', '-c', 'dewiar:mailclean', CRON_FILE], $ac);
    return ['top_rcpt' => top_n($rcpt, 5), 'top_from' => top_n($from, 5), 'subjects' => array_values(array_unique($subjects)), 'kind' => $kind,
        'cron' => $cron, 'autoclean' => (int) trim((string) $ac) > 0];
}

/** Автоочистка: раз в сутки удалять письма, замороженные дольше двух дней. */
function mail_autoclean(bool $on): void
{
    $jobs = array_values(array_filter(cron_read(), function ($j) {
        return $j['id'] !== 'a11c1ea0';
    }));
    if ($on) {
        if (!which(['exiqgrep'])) {
            fail('Автоочистка доступна только для Exim.');
        }
        $jobs[] = ['id' => 'a11c1ea0', 'comment' => 'Автоочистка замороженных писем (dewiar:mailclean)', 'schedule' => '30 4 * * *', 'user' => 'root',
            'command' => 'exiqgrep -z -o 172800 -i | xargs -r ' . (which(['exim4', 'exim']) ?: 'exim') . ' -Mrm >/dev/null 2>&1'];
    }
    cron_write($jobs);
    echo $on ? "Автоочистка включена: каждый день в 04:30 удаляются письма, замороженные дольше двух дней.\n" : "Автоочистка выключена.\n";
    exit(0);
}

function mail_flush(): void
{
    $exim = which(['exim4', 'exim']);
    $rc = $exim ? run([$exim, '-qff'], $out) : run(['postqueue', '-f'], $out);
    echo trim((string) $out), "\nЗапущена повторная отправка писем из очереди.\n";
    exit($rc === 0 ? 0 : 1);
}

/** Текст без управляющих последовательностей терминала: задание, запустившее редактор или цветной вывод, оставляет их в письме. */
function mail_clean_text(string $t): string
{
    $t = (string) preg_replace('/\x1b\[[0-9;?]*[ -\/]*[@-~]|\x1b[()][A-Za-z0-9]|\x1b[^\[()]/', '', $t);
    $t = (string) preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', '', $t);
    $t = (string) preg_replace('/[ \t]{4,}/', '   ', $t);
    return trim((string) preg_replace('/\n[ \t]*(\n[ \t]*)+/', "\n", $t));
}

/** Заголовок письма в читаемом виде: «=?UTF-8?B?...?=» превращается в текст. */
function mail_decode_header(string $h): string
{
    $d = function_exists('iconv_mime_decode') ? @iconv_mime_decode($h, ICONV_MIME_DECODE_CONTINUE_ON_ERROR, 'UTF-8') : false;
    return mb_substr(trim($d !== false && $d !== '' ? $d : $h), 0, 200);
}

/**
 * Разбор письма-возврата Exim («Mail delivery failed»): кому исходное письмо не дошло и почему, что это было за письмо
 * и какая программа его отправила. Для письма, которое возвратом не является, 'bounce' => false.
 */
function mail_bounce_parse(string $body): array
{
    $r = ['bounce' => false, 'failed' => [], 'subject' => '', 'from' => '', 'to' => '', 'script' => '', 'user' => '', 'cron' => '', 'excerpt' => ''];
    if (!preg_match('/could not be delivered|delivery (has )?failed|has not been delivered|Delivery Status Notification/i', substr($body, 0, 2000))) {
        return $r;
    }
    $r['bounce'] = true;
    // блок с адресами кончается строкой-разделителем: «------ This is a copy…» в простом возврате или «--граница» в составном
    if (preg_match('/address(?:\(es\))? failed:[ \t]*\r?\n(.*?)(?=\r?\n--|\z)/s', $body, $m)) {
        foreach (preg_split('/\r?\n[ \t]*\r?\n/', trim($m[1], "\r\n")) as $blk) {
            $ls = array_values(array_filter(array_map('trim', explode("\n", $blk)), 'strlen'));
            if ($ls && preg_match('/^[^\s@]+@\S+$|^[A-Za-z0-9._-]+$/', $ls[0])) {
                $r['failed'][] = ['addr' => mb_substr($ls[0], 0, 120), 'why' => mb_substr(implode(' ', array_slice($ls, 1)), 0, 400)];
            }
        }
    }
    // исходное письмо: после строки «This is a copy of the message» или в части «message/rfc822» составного возврата
    if (preg_match('/^-{4,} This is a copy of the message.*$|^Content-type:\s*(?:message\/rfc822|text\/rfc822-headers)[^\n]*$/mi', $body, $mm, PREG_OFFSET_CAPTURE)) {
        $orig = ltrim(substr($body, $mm[0][1] + strlen($mm[0][0])), "\r\n");
        [$head, $text] = array_pad(preg_split('/\r?\n\r?\n/', $orig, 2), 2, '');
        $text = (string) preg_replace('/\r?\n--\S+--\s*\z/', '', (string) $text); // закрывающая граница составного письма
        $head = (string) preg_replace('/\r?\n[ \t]+/', ' ', $head); // заголовок, перенесённый на несколько строк
        foreach (['subject' => 'Subject', 'from' => 'From', 'to' => 'To'] as $k => $h) {
            if (preg_match('/^' . $h . ':[ \t]*(.*)$/mi', $head, $x)) {
                $r[$k] = mail_decode_header($x[1]);
            }
        }
        if (preg_match('/^X-PHP-(?:Originating-)?Script:[ \t]*(.*)$/mi', $head, $x)) {
            $r['script'] = mb_substr((string) preg_replace('/^\d+:/', '', trim($x[1])), 0, 200); // «1003:cron.php» — номер пользователя и имя скрипта
        }
        if (preg_match('/^Received: from (\S+) by \S+ with local/mi', $head, $x)) {
            $r['user'] = $x[1];
        }
        if (preg_match('/^Cron <([^@>]+)@[^>]*>\s*(.+)$/', $r['subject'], $x)) { // планировщик шлёт владельцу всё, что задание вывело на экран
            $r['user'] = $r['user'] !== '' ? $r['user'] : $x[1];
            $r['cron'] = $x[2];
        }
        $r['excerpt'] = mb_substr(mail_clean_text((string) $text), 0, 600);
    }
    return $r;
}

/** Причина отказа простыми словами. Незнакомая причина возвращается как есть. */
function mail_why_ru(string $why): string
{
    $map = [
        '/unrouteable address/i' => 'у этого адреса нет почтового ящика на сервере, и сервер не знает, куда доставить письмо',
        '/sender (address |domain )?(rejected|verif|not found|invalid|unknown)|sender .{0,60}(does not exist|not exist|rejected)|domain of sender|envelope.?from/i' => 'почтовый сервер получателя не принял адрес отправителя: письмо отправлено от имени пользователя сервера, а не с настоящего ящика',
        '/mailbox is full|quota|over ?quota/i' => 'ящик получателя переполнен',
        '/retry time(out)? (not reached|exceeded)|all hosts .* have been failing|connection (refused|timed out)|no route to host/i' => 'почтовый сервер получателя не отвечает: сервер пробовал несколько раз и сдался',
        '/spam|blocked|blacklist|block ?list|reputation|spf|dkim|dmarc|policy/i' => 'почтовый сервер получателя отверг письмо как нежелательное',
        '/user unknown|no such user|unknown user|recipient address rejected|mailbox unavailable|invalid recipient|(mailbox|user|account|recipient)[^.]{0,40}(does not exist|not found)/i' => 'такого ящика у получателя нет',
        '/relay (access )?denied|relay not permitted|relaying denied/i' => 'почтовый сервер получателя не принимает почту для этого адреса',
    ];
    foreach ($map as $re => $ru) {
        if (preg_match($re, $why)) {
            return $ru;
        }
    }
    return '';
}

/**
 * Что на самом деле лежит в замороженных письмах. Из очереди берётся по несколько свежих писем для каждого из главных
 * получателей, каждое вскрывается и разбирается; одинаковые складываются в группы. Тексты писем наружу не отдаются, только
 * тема, адреса, причина отказа и программа-отправитель.
 */
function mail_dissect(string $queue, string $exim): array
{
    $byRcpt = []; // получатель => ид замороженных писем, от старых к новым
    $cur = null;
    foreach (explode("\n", $queue) as $line) {
        if (preg_match('/^\s*\S+\s+\S+\s+([A-Za-z0-9\-]{16,30})\s+<[^>]*>(.*)$/', $line, $m)) {
            $cur = strpos($m[2], 'frozen') !== false ? $m[1] : null;
        } elseif ($cur !== null && preg_match('/^\s+(?:[D+]\s+)?(\S+@\S+)\s*$/', $line, $m)) {
            $byRcpt[$m[1]][] = $cur;
        }
    }
    uasort($byRcpt, function ($a, $b) {
        return count($b) <=> count($a);
    });
    $groups = [];
    $seen = 0;
    $personal = null;
    foreach (array_slice($byRcpt, 0, 5, true) as $rcpt => $ids) {
        foreach (array_slice($ids, -6) as $id) {
            run([$exim, '-Mvb', $id], $body);
            $body = substr((string) $body, 0, 32768);
            $b = mail_bounce_parse($body);
            if (!$b['bounce']) { // не возврат: обычное письмо, которое сервер не смог доставить
                run([$exim, '-Mvh', $id], $h);
                $b['subject'] = preg_match('/^\d+\s+Subject:\s*(.+)$/mi', (string) $h, $x) ? mail_decode_header($x[1]) : '';
                $b['from'] = preg_match('/^\d+F?\s+From:\s*(.+)$/mi', (string) $h, $x) ? mail_decode_header($x[1]) : '';
                if (preg_match('/^Cron <([^@>]+)@[^>]*>\s*(.+)$/', $b['subject'], $x)) {
                    $b['user'] = $x[1];
                    $b['cron'] = $x[2];
                }
            }
            $seen++;
            $f = $b['failed'][0] ?? ['addr' => '', 'why' => ''];
            $src = $b['cron'] !== '' ? 'cron' : ($b['script'] !== '' ? 'php' : ($b['user'] !== '' ? 'local' : ($b['bounce'] ? 'unknown' : 'plain')));
            $subjKey = (string) preg_replace('/\d+/', '#', $b['subject']);
            $dom = strtolower((string) substr((string) strrchr($f['addr'], '@'), 1));
            $key = md5($rcpt . '|' . $src . '|' . $b['user'] . '|' . $b['cron'] . '|' . $b['script'] . '|' . $subjKey . '|' . $dom . '|' . preg_replace('/\d+/', '#', $f['why']));
            if (!isset($groups[$key])) {
                $groups[$key] = ['rcpt' => $rcpt, 'total' => count($ids), 'n' => 0, 'bounce' => $b['bounce'], 'src' => $src, 'user' => $b['user'], 'cron' => mb_substr($b['cron'], 0, 300),
                    'script' => $b['script'], 'subject' => $b['subject'], 'from' => $b['from'], 'to' => [], 'why' => $f['why'], 'why_ru' => mail_why_ru($f['why']), 'id' => $id,
                    'output' => $b['cron'] !== '' ? scrub($b['excerpt']) : '']; // отчёт планировщика — это вывод задания; тексты остальных писем наружу не отдаются
                if ($b['cron'] !== '' && $b['user'] !== '') { // то же задание в личном расписании пользователя: его можно отключить кнопкой
                    $personal = $personal ?? cron_personal();
                    foreach ($personal as $pj) {
                        if ($pj['user'] === $b['user'] && !$pj['off'] && $pj['cmd'] === trim($b['cron'])) {
                            $groups[$key]['cron_key'] = $pj['user'] . ':' . $pj['key'];
                            break;
                        }
                    }
                }
            }
            $groups[$key]['n']++;
            $groups[$key]['id'] = $id;
            if ($f['addr'] !== '' && !in_array($f['addr'], $groups[$key]['to'], true) && count($groups[$key]['to']) < 4) {
                $groups[$key]['to'][] = $f['addr'];
            }
        }
    }
    $groups = array_values($groups);
    usort($groups, function ($a, $b) {
        return [$b['total'], $b['n']] <=> [$a['total'], $a['n']];
    });
    return ['groups' => $groups, 'seen' => $seen];
}

/** Одно письмо из очереди целиком: заголовки и текст. Пароли и ключи в тексте скрываются. */
function mail_show(string $id): void
{
    $exim = which(['exim4', 'exim']);
    if (!$exim || !preg_match('/^[A-Za-z0-9\-]{16,30}$/', $id)) {
        fail('Письмо не найдено.');
    }
    if (run([$exim, '-Mvb', $id], $body) !== 0 || trim((string) $body) === '') {
        fail('Такого письма в очереди уже нет: его доставили или удалили. Обновите страницу.');
    }
    run([$exim, '-Mvh', $id], $h);
    $head = [];
    foreach (explode("\n", (string) $h) as $l) {
        if (preg_match('/^\d+[A-Z*]?\s+((?:From|To|Subject|Date|Reply-To):.*)$/i', $l, $m)) {
            $head[] = mail_decode_header($m[1]);
        }
    }
    $body = (string) $body;
    $cut = strlen($body) > 12000;
    $text = (string) preg_replace_callback('/=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=(?:\s*=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=)*/', function ($m) { // темы вида «=?UTF-8?B?…?=» внутри возврата
        return mail_decode_header($m[0]);
    }, substr($body, 0, 12000));
    $text = (string) preg_replace('/\x1b\[[0-9;?]*[ -\/]*[@-~]|\x1b[()][A-Za-z0-9]|\x1b[^\[()]|[\x00-\x08\x0b-\x1f\x7f]/', '', $text); // управляющие символы терминала
    echo scrub(implode("\n", $head) . "\n\n" . $text), $cut ? "\n\n… письмо длиннее, показано начало." : '', "\n";
    exit(0);
}

/** Удаляет из очереди замороженные письма одного получателя. */
function mail_clear_rcpt(string $addr): void
{
    $exim = which(['exim4', 'exim']);
    if (!$exim || !which(['exiqgrep'])) {
        fail('Удаление писем из очереди доступно только для Exim.');
    }
    if (!preg_match('/^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+$/', $addr)) {
        fail('Неверный адрес получателя.');
    }
    run(['exiqgrep', '-z', '-i', '-r', '^' . preg_quote($addr, '/') . '$'], $o);
    $ids = array_values(array_filter(array_map('trim', explode("\n", (string) $o)), function ($i) {
        return (bool) preg_match('/^[A-Za-z0-9\-]{16,30}$/', $i);
    }));
    if (!$ids) {
        fail("Замороженных писем для $addr в очереди нет.");
    }
    foreach (array_chunk($ids, 200) as $chunk) {
        run(array_merge([$exim, '-Mrm'], $chunk), $o);
    }
    echo "Удалено замороженных писем для $addr: ", count($ids), ".\nЕсли программа продолжает их отправлять, они появятся снова: причина показана в блоке «Что в этих письмах».\n";
    exit(0);
}

function mail_clear_frozen(): void
{
    $exim = which(['exim4', 'exim']);
    if (!$exim || !which(['exiqgrep'])) {
        fail('Удаление замороженных писем доступно только для Exim.');
    }
    run(['exiqgrep', '-z', '-i'], $o);
    $ids = array_values(array_filter(array_map('trim', explode("\n", (string) $o)), function ($i) {
        return (bool) preg_match('/^[A-Za-z0-9\-]{16,30}$/', $i);
    }));
    if (!$ids) {
        fail('Замороженных писем в очереди нет.');
    }
    foreach (array_chunk($ids, 200) as $chunk) {
        run(array_merge([$exim, '-Mrm'], $chunk), $o);
    }
    echo 'Удалено замороженных писем: ', count($ids), ".\n";
    exit(0);
}

/* ---------- Аналитика посещений по журналам nginx ---------- */

const LOG_RE  = '/^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) (\S+)[^"]*" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?/';
// Строка обычного вида, но в кавычках не запрос HTTP: пусто, обрывок TLS, чужой протокол. Так стучатся сканеры, nginx отвечает им 400.
const LOG_JUNK_RE = '/^(\S+) \S+ \S+ \[([^\]]+)\] "(.{0,8192}?)" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?/';
const LOG_JUNK = '(не HTTP-запрос)';
const BOT_RE  = '/bot|crawl|spider|slurp|curl|wget|python|scrapy|headless|monitor|uptime|scan/i';

function log_time(string $s): int
{
    static $cache = [];
    $k = substr($s, 0, 17); // дд/Мес/гггг:ЧЧ:ММ
    if (!isset($cache[$k])) {
        if (count($cache) > 20000) {
            $cache = [];
        }
        $dt = DateTime::createFromFormat('d/M/Y:H:i:s O', $s);
        $cache[$k] = $dt ? $dt->getTimestamp() - (int) substr($s, 18, 2) : 0;
    }
    return $cache[$k] ? $cache[$k] + (int) substr($s, 18, 2) : 0;
}

/**
 * Разбирает строку журнала доступа. В $m — те же поля, что даёт LOG_RE: адрес, время, метод, путь, код, байты, источник, клиент.
 * Запрос, который не является запросом HTTP, тоже понятая строка: метод «-», вместо пути LOG_JUNK.
 */
function log_parse(string $line, ?array &$m): bool
{
    if (preg_match(LOG_RE, $line, $m)) {
        return true;
    }
    if (!preg_match(LOG_JUNK_RE, $line, $j)) {
        return false;
    }
    $m = [$j[0], $j[1], $j[2], '-', LOG_JUNK, $j[4], $j[5], $j[6] ?? '', $j[7] ?? ''];
    return true;
}

/** Читает хвост журнала и вызывает $fn для каждой записи новее $since. Возвращает [разобрано, не разобрано, пример]. */
function log_iter(string $path, int $since, int $tail, callable $fn): array
{
    $ok = 0;
    $bad = 0;
    $sample = '';
    $h = @fopen($path, 'r');
    if (!$h) {
        return [0, 0, ''];
    }
    $size = (int) (fstat($h)['size'] ?? 0);
    if ($size > $tail) {
        fseek($h, $size - $tail);
        fgets($h);
    }
    while (($line = fgets($h)) !== false) {
        if (!log_parse($line, $m)) {
            $bad += trim($line) !== '' ? 1 : 0;
            if ($sample === '') {
                $sample = substr(trim($line), 0, 300);
            }
            continue;
        }
        $ts = log_time($m[2]);
        if ($ts < $since) {
            continue;
        }
        $ok++;
        $fn($m[1], $ts, $m[4], (int) $m[5], $m[6] === '-' ? 0 : (int) $m[6], $m[7] ?? '', $m[8] ?? '');
    }
    fclose($h);
    return [$ok, $bad, $sample];
}

function top_n(array $counts, int $n = 10): array
{
    arsort($counts);
    $out = [];
    foreach (array_slice($counts, 0, $n, true) as $k => $v) {
        $out[] = [(string) $k, $v];
    }
    return $out;
}

function analytics(string $domain, int $hours): array
{
    $hours = $hours === 168 ? 168 : 24;
    $start = (int) (floor((time() - $hours * 3600) / 3600) * 3600) + 3600;
    $sites = load_sites(false);
    $detail = $domain !== '*';
    if ($detail && !isset($sites[$domain])) {
        fail('Сайт не найден');
    }
    $series = array_fill(0, $hours, [0, 0]);
    $summary = [];
    $tot = ['hits' => 0, 'bytes' => 0, 'e4' => 0, 'e5' => 0, 'bots' => 0];
    $allIps = [];
    $status = [2 => 0, 3 => 0, 4 => 0, 5 => 0];
    $urls = [];
    $ips = [];
    $refs = [];
    $nf = [];
    $err = [];
    $badSample = '';
    $badCount = 0;
    $seenLogs = [];
    foreach ($detail ? [$domain => $sites[$domain]] : $sites as $d => $s) {
        $log = $s['access_log'];
        $row = ['domain' => $d, 'hits' => 0, 'visitors' => 0, 'bytes' => 0, 'e4' => 0, 'e5' => 0, 'bots' => 0, 'log' => false];
        if ($log && !isset($seenLogs[$log])) {
            $seenLogs[$log] = true;
            $siteIps = [];
            foreach ([$log . '.1', $log] as $file) {
                if (!is_file($file) || ($file !== $log && filemtime($file) < $start)) {
                    continue;
                }
                $row['log'] = true;
                $r = log_iter($file, $start, 25165824, function ($ip, $ts, $url, $st, $bytes, $ref, $ua) use (&$row, &$siteIps, &$series, &$status, &$urls, &$ips, &$refs, &$nf, &$err, $start, $hours, $detail, $d) {
                    $row['hits']++;
                    $row['bytes'] += $bytes;
                    $siteIps[$ip] = true;
                    $b = (int) (($ts - $start) / 3600);
                    if ($b >= 0 && $b < $hours) {
                        $series[$b][0]++;
                        if ($st >= 500) {
                            $series[$b][1]++;
                        }
                    }
                    if ($st >= 500) {
                        $row['e5']++;
                    } elseif ($st >= 400) {
                        $row['e4']++;
                    }
                    if (($url === LOG_JUNK && $st === 400) || ($ua !== '' && preg_match(BOT_RE, $ua))) { // не HTTP-запрос с ответом 400 шлют сканеры; 408 бывает и у обычного браузера
                        $row['bots']++;
                    }
                    if (!$detail) {
                        return;
                    }
                    $cls = (int) ($st / 100);
                    if (isset($status[$cls])) {
                        $status[$cls]++;
                    }
                    $u = substr((string) strtok($url, '?'), 0, 120);
                    $urls[$u] = ($urls[$u] ?? 0) + 1;
                    $ips[$ip] = ($ips[$ip] ?? 0) + 1;
                    if ($st === 404) {
                        $nf[$u] = ($nf[$u] ?? 0) + 1;
                    } elseif ($st >= 500) {
                        $err[$u] = ($err[$u] ?? 0) + 1;
                    }
                    $host = $ref !== '' && $ref !== '-' ? (string) parse_url($ref, PHP_URL_HOST) : '';
                    if ($host !== '' && $host !== $d && $host !== "www.$d") {
                        $refs[$host] = ($refs[$host] ?? 0) + 1;
                    }
                    foreach ([&$urls, &$ips, &$refs, &$nf] as &$arr) { // не даём таблицам разрастаться
                        if (count($arr) > 60000) {
                            arsort($arr);
                            $arr = array_slice($arr, 0, 20000, true);
                        }
                    }
                });
                if ($r[1] > $r[0] && $r[2] !== '') {
                    $badSample = $r[2];
                    $badCount += $r[1];
                }
            }
            $row['visitors'] = count($siteIps);
            $allIps += $siteIps;
        }
        foreach (['hits', 'bytes', 'e4', 'e5', 'bots'] as $k) {
            $tot[$k] += $row[$k];
        }
        $summary[] = $row;
    }
    usort($summary, function ($a, $b) {
        return $b['hits'] <=> $a['hits'];
    });
    $pts = [];
    foreach ($series as $i => $v) {
        $pts[] = [$start + $i * 3600 + 1800, $v[0], $v[1]];
    }
    $out = ['hours' => $hours, 'start' => $start, 'totals' => $tot + ['visitors' => count($allIps)], 'series' => $pts,
        'bad_sample' => $badSample, 'bad_count' => $badCount];
    if ($detail) {
        $out += ['domain' => $domain, 'log' => $summary[0]['log'], 'status' => $status, 'top_urls' => top_n($urls), 'top_ips' => top_n($ips),
            'top_refs' => top_n($refs), 'top_404' => top_n($nf), 'top_5xx' => top_n($err)];
    } else {
        $out['sites'] = $summary;
    }
    return $out;
}

/* ---------- Оповещения в Telegram ---------- */

const ALERT_CFG   = '/etc/dewiar-panel/alerts.json';
const ALERT_STATE = '/etc/dewiar-panel/alerts-state.json';
const THROTTLE    = '/var/lib/dewiar-panel/login-throttle.json';
const ALERT_RULES = [
    'cert' => ['on' => true],
    'disk' => ['on' => true, 'value' => 90, 'min' => 50, 'max' => 99],
    'mem' => ['on' => true, 'value' => 92, 'min' => 50, 'max' => 99],
    'load' => ['on' => true, 'value' => 2, 'min' => 1, 'max' => 20],
    'service' => ['on' => true],
    'site' => ['on' => true],
    'queue' => ['on' => true, 'value' => 200, 'min' => 10, 'max' => 100000],
    'errors' => ['on' => true, 'value' => 50, 'min' => 5, 'max' => 100000],
    'traffic' => ['on' => true, 'value' => 5, 'min' => 2, 'max' => 100],
    'login' => ['on' => true],
    'update' => ['on' => true],
    'digest' => ['on' => false, 'value' => 9, 'min' => 0, 'max' => 23], // ежедневная сводка: выключена, пока её не включат; значение — час отправки
];

function alerts_cfg(): array
{
    $c = json_decode((string) @file_get_contents(ALERT_CFG), true);
    $c = (is_array($c) ? $c : []) + ['enabled' => false, 'token' => '', 'chat_id' => '', 'rules' => [], 'mailboxes' => []];
    foreach (ALERT_RULES as $k => $def) {
        $r = ($c['rules'][$k] ?? []) + $def;
        $c['rules'][$k] = ['on' => (bool) $r['on']] + (isset($def['value']) ? ['value' => (int) $r['value']] : []);
    }
    return $c;
}

/**
 * Адрес API Telegram. По умолчанию api.telegram.org; там, где он недоступен, владелец указывает адрес посредника,
 * который принимает те же запросы (https://посредник/bot<токен>/метод) и передаёт их в Telegram.
 */
function tg_base(): string
{
    $b = rtrim((string) (alerts_cfg()['api'] ?? ''), '/');
    return $b !== '' ? $b : 'https://api.telegram.org';
}

/** Сохраняет адрес API Telegram. Если бот уже подключён, сначала проверяет, что через новый адрес он отвечает. */
function alerts_api(): void
{
    $in = json_decode((string) stream_get_contents(STDIN), true) ?: [];
    $api = rtrim(trim((string) ($in['api'] ?? '')), '/');
    if ($api !== '' && !preg_match('~^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:\d{2,5})?(/[A-Za-z0-9._\~/-]{0,200})?$~i', $api)) {
        fail('Адрес должен начинаться с https:// и вести на сервер-посредник, например https://tg.example.com. По http токен бота был бы виден в пути.');
    }
    $c = alerts_cfg();
    $old = (string) ($c['api'] ?? '');
    $c['api'] = $api;
    file_put_contents(ALERT_CFG, json_encode($c, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
    chmod(ALERT_CFG, 0600);
    $ok = true;
    if ($c['token'] !== '') {
        [$ok, $me] = tg_call($c['token'], 'getMe', []);
        if (!$ok && $api !== '') {
            $c['api'] = $old; // новый адрес не работает: возвращаем прежний, чтобы оповещения не замолчали
            file_put_contents(ALERT_CFG, json_encode($c, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
            fail('Через этот адрес бот не отвечает, прежний адрес оставлен. Ответ: ' . (is_string($me) ? $me : 'нет'));
        }
    }
    if ($api === '') { // возврат к прямому адресу сохраняется всегда, даже если Telegram сейчас не отвечает
        echo 'Панель обращается к Telegram напрямую: api.telegram.org.', $ok ? '' : ' Сейчас бот по этому адресу не отвечает.', "\n";
    } else {
        echo "Панель обращается к Telegram через $api.", $c['token'] !== '' ? ' Бот ответил.' : '', "\n";
    }
}

/* ---------- Восстановление пароля владельца через Telegram ----------
   Чат оповещений при этом становится вторым ключом от панели, поэтому возможность выключена, пока владелец
   сам не включит её, подтвердив паролем. Работает только с личным чатом и только при прямой связи с Telegram:
   в группе код увидели бы все участники, а сервер-посредник видит тексты сообщений. Разрешение привязано
   к чату, для которого выдано: стоит сменить бота или чат, и оно перестаёт действовать. */

const RECOVER_STATE = '/etc/dewiar-panel/recover.json';

/** Почему восстановление через Telegram сейчас невозможно; пустая строка — возможно. */
function recover_block(array $c): string
{
    if ($c['token'] === '' || (string) $c['chat_id'] === '') {
        return 'Сначала подключите бота Telegram и получите от него проверочное сообщение.';
    }
    if (!preg_match('/^[1-9]\d*$/', (string) $c['chat_id'])) {
        return 'Оповещения приходят в группу или канал. Код для смены пароля увидели бы все участники, поэтому восстановление работает только с личным чатом.';
    }
    if ((string) ($c['api'] ?? '') !== '') {
        return 'Telegram подключён через сервер-посредник, а он видит тексты сообщений, в том числе код для смены пароля. Восстановление работает только при прямой связи с api.telegram.org.';
    }
    return '';
}

function recover_on(array $c): bool
{
    return (string) ($c['recover'] ?? '') !== '' && (string) $c['recover'] === (string) $c['chat_id'] && recover_block($c) === '';
}

/** Включает или выключает восстановление. Включить может только владелец панели, подтвердив своим паролем. */
function alerts_recover(): void
{
    $in = json_decode((string) stream_get_contents(STDIN), true) ?: [];
    $c = alerts_cfg();
    if (empty($in['on'])) {
        unset($c['recover']);
        alerts_cfg_write($c);
        @unlink(RECOVER_STATE);
        echo "Восстановление пароля через Telegram выключено. Сменить забытый пароль теперь можно только на сервере: sudo dewiar-panel password\n";
        return;
    }
    $panel = is_file(PANEL_CFG) ? (array) (require PANEL_CFG) : [];
    if ((string) ($in['login'] ?? '') !== (string) ($panel['login'] ?? '')) {
        fail('Включить восстановление может только владелец панели: пользователь, созданный при установке.');
    }
    if ((string) ($in['password'] ?? '') === '' || !password_verify((string) $in['password'], (string) ($panel['pass_hash'] ?? ''))) {
        sleep(2);
        fail('Пароль не подошёл. Введите тот пароль, с которым вы входите в панель.');
    }
    if (($why = recover_block($c)) !== '') {
        fail($why);
    }
    [$ok, $err] = tg_call($c['token'], 'sendMessage', ['chat_id' => $c['chat_id'], 'text' => "🔑 Dewiar Server Panel на " . gethostname()
        . ": через этот чат теперь можно сменить забытый пароль панели.\n\nБерегите доступ к чату: тот, кто его читает, сможет войти в панель. Выключается в разделе «Оповещения»."]);
    if (!$ok) {
        fail('Не удалось отправить сообщение в чат, восстановление не включено: ' . (is_string($err) ? $err : 'нет ответа'));
    }
    $c['recover'] = (string) $c['chat_id'];
    alerts_cfg_write($c);
    echo "Восстановление пароля через Telegram включено. В чат отправлено сообщение об этом.\nНа странице входа появится «Забыли пароль?» → «Прислать код в Telegram».\n";
}

/** Вызывается до входа в панель: отправляет в чат одноразовый код. Не больше трёх кодов в час. */
function recover_send(string $ip): void
{
    $c = alerts_cfg();
    if (!recover_on($c)) {
        fail('Восстановление пароля через Telegram не включено.');
    }
    $st = json_decode((string) @file_get_contents(RECOVER_STATE), true) ?: [];
    $sent = array_values(array_filter((array) ($st['sent'] ?? []), function ($t) {
        return (int) $t > time() - 3600;
    }));
    if (count($sent) >= 3) {
        fail('Код уже запрашивали три раза за последний час. Следующий можно получить через ' . max(1, (int) ceil(($sent[0] + 3600 - time()) / 60)) . ' мин. Или смените пароль на сервере: sudo dewiar-panel password');
    }
    $code = str_pad((string) random_int(0, 99999999), 8, '0', STR_PAD_LEFT);
    $sent[] = time();
    // Код на диске не хранится: только его хеш, срок и число попыток
    file_put_contents(RECOVER_STATE, json_encode(['sent' => $sent, 'hash' => hash('sha256', $code), 'exp' => time() + 600, 'tries' => 0]), LOCK_EX);
    chmod(RECOVER_STATE, 0600);
    [$ok, $err] = tg_call($c['token'], 'sendMessage', ['chat_id' => $c['chat_id'], 'text' => "🔑 Код для смены пароля Dewiar Server Panel на " . gethostname() . ":\n\n"
        . substr($code, 0, 4) . ' ' . substr($code, 4) . "\n\nДействует 10 минут, сработает один раз."
        . (filter_var($ip, FILTER_VALIDATE_IP) ? "\nЗапрошен с адреса $ip." : '') . "\n\nЕсли вы его не запрашивали, ничего не делайте: без кода пароль не изменится."]);
    if (!$ok) {
        fail('Не удалось отправить код в Telegram: ' . (is_string($err) ? $err : 'нет ответа') . "\nСмените пароль на сервере: sudo dewiar-panel password");
    }
    echo "Код отправлен в чат Telegram, куда приходят оповещения панели. Он действует 10 минут.\n";
}

/** Вызывается до входа в панель: по коду из чата задаёт владельцу новый пароль. Пять попыток на код. */
function recover_apply(): void
{
    $in = json_decode((string) stream_get_contents(STDIN), true) ?: [];
    $c = alerts_cfg();
    $st = json_decode((string) @file_get_contents(RECOVER_STATE), true) ?: [];
    if (!recover_on($c) || empty($st['hash']) || (int) ($st['exp'] ?? 0) < time() || (int) ($st['tries'] ?? 0) >= 5) {
        fail('Код не подошёл или уже не действует. Запросите новый.');
    }
    $pass = (string) ($in['password'] ?? '');
    if (strlen($pass) < 10 || strlen($pass) > 200) {
        fail('Пароль должен быть не короче 10 символов.');
    }
    $st['tries'] = (int) $st['tries'] + 1; // попытку считаем до сравнения: оборванный запрос не даёт лишней
    file_put_contents(RECOVER_STATE, json_encode($st), LOCK_EX);
    $code = (string) preg_replace('/\D/', '', (string) ($in['code'] ?? ''));
    if (strlen($code) !== 8 || !hash_equals((string) $st['hash'], hash('sha256', $code))) {
        sleep(2);
        fail('Код не подошёл или уже не действует.' . ($st['tries'] >= 5 ? ' Попытки закончились: запросите новый код.' : ' Осталось попыток: ' . (5 - $st['tries']) . '.'));
    }
    file_put_contents(RECOVER_STATE, json_encode(['sent' => (array) ($st['sent'] ?? [])]), LOCK_EX); // код сработал: второй раз он не подойдёт
    panel_cfg_update(function ($cfg) use ($pass) {
        $cfg['pass_hash'] = password_hash($pass, PASSWORD_DEFAULT);
        return $cfg;
    });
    $panel = (array) (require PANEL_CFG);
    $data = (string) ($panel['data_dir'] ?? '/var/lib/dewiar-panel');
    @unlink(THROTTLE);
    foreach (glob("$data/sessions/sess_*") ?: [] as $f) { // все открытые сеансы закрываются: войти можно только с новым паролем
        @unlink($f);
    }
    tg_call($c['token'], 'sendMessage', ['chat_id' => $c['chat_id'], 'text' => "✅ Пароль Dewiar Server Panel на " . gethostname() . " изменён по коду из этого чата. Все открытые сеансы закрыты.\n\n"
        . "Если это сделали не вы: выполните на сервере sudo dewiar-panel password и выключите восстановление через Telegram в разделе «Оповещения»."]);
    echo 'Пароль изменён. Войдите с логином «', (string) ($panel['login'] ?? ''), "» и новым паролем.\n";
}

function tg_call(string $token, string $method, array $params): array
{
    $base = tg_base();
    $http = ['method' => 'POST', 'timeout' => 10, 'ignore_errors' => true,
        'header' => "Content-Type: application/x-www-form-urlencoded\r\n", 'content' => http_build_query($params)];
    $d = null;
    // Вторая попытка идёт строго по IPv4: на серверах с неработающим IPv6 первая может зависнуть.
    foreach ([[], ['socket' => ['bindto' => '0:0']]] as $extra) {
        $raw = @file_get_contents("$base/bot$token/$method", false, stream_context_create(['http' => $http] + $extra));
        $d = json_decode((string) $raw, true);
        if (is_array($d)) {
            break;
        }
    }
    if (!is_array($d) && function_exists('ai_cfg') && ($proxy = (string) ai_cfg()['proxy']) !== '') { // Telegram недоступен напрямую: пробуем через прокси
        [$code, $resp] = ai_http('POST', "$base/bot$token/$method", [], (string) json_encode($params, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), $proxy, 15);
        $d = $code !== 0 ? json_decode($resp, true) : null;
    }
    if (!is_array($d)) {
        return [false, $base === 'https://api.telegram.org'
            ? 'Нет связи с api.telegram.org. Проверьте, что сервер может выходить в интернет. Если Telegram у хостинга закрыт, укажите адрес посредника: «Оповещения» → «Telegram недоступен с сервера».'
            : 'Нет связи с посредником ' . parse_url($base, PHP_URL_HOST) . '. Проверьте адрес и что посредник работает и пускает этот сервер.'];
    }
    return [!empty($d['ok']), !empty($d['ok']) ? ($d['result'] ?? []) : (string) ($d['description'] ?? 'ошибка Telegram')];
}

function alerts_save(): void
{
    $in = json_decode((string) stream_get_contents(STDIN), true) ?: [];
    $c = alerts_cfg();
    $token = trim((string) ($in['token'] ?? ''));
    if ($token !== '') {
        if (!preg_match('/^\d{6,12}:[A-Za-z0-9_\-]{30,60}$/', $token)) {
            fail('Токен бота выглядит неверно. Скопируйте его целиком из сообщения @BotFather, пример: 123456789:AAH...');
        }
        $c['token'] = $token;
    }
    $chat = trim((string) ($in['chat_id'] ?? ''));
    if ($chat !== '' && !preg_match('/^-?\d{4,16}$/', $chat)) {
        fail('Номер чата состоит только из цифр (у групп начинается с минуса).');
    }
    if ($chat !== '' && $chat !== $c['chat_id']) { // пустое поле найденный чат не стирает
        $c['chat_id'] = $chat;
        $c['chat_name'] = '';
    }
    $c['enabled'] = !empty($in['enabled']);
    $c['mailboxes'] = array_values(array_filter(array_map('strval', (array) ($in['mailboxes'] ?? [])), function ($m) {
        return (bool) preg_match('/^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}$/', $m);
    }));
    foreach (ALERT_RULES as $k => $def) {
        $c['rules'][$k]['on'] = !empty($in['rules'][$k]['on']);
        if (isset($def['value'])) {
            $c['rules'][$k]['value'] = max($def['min'], min($def['max'], (int) ($in['rules'][$k]['value'] ?? $def['value'])));
        }
    }
    // Настройки сохраняются всегда. Если для включения чего-то не хватает, запоминаем желание
    // и включаем оповещения сами, как только найдётся чат.
    $c['want'] = $c['enabled'];
    $missing = $c['token'] === '' ? 'token' : ($c['chat_id'] === '' ? 'chat' : '');
    if ($missing !== '') {
        $c['enabled'] = false;
    }
    $botName = '';
    $tokenWarn = '';
    if ($token !== '') { // новый токен сразу проверяем у Telegram
        [$ok, $me] = tg_call($token, 'getMe', []);
        if ($ok && is_array($me)) {
            $botName = (string) ($me['username'] ?? '');
            $c['bot'] = $botName;
        } elseif (is_string($me) && stripos($me, 'unauthorized') !== false) {
            fail("Telegram не принял этот токен. Скопируйте его заново из сообщения @BotFather целиком, без пробелов.");
        } else {
            $tokenWarn = "Проверить токен не удалось: " . (is_string($me) ? $me : 'нет ответа от Telegram') . "\n";
        }
    }
    alerts_cfg_write($c);
    if ($botName !== '') {
        echo "Бот @$botName подключён.\n";
    }
    echo $tokenWarn;
    if ($missing === 'token') {
        echo "Настройки сохранены. Чтобы оповещения заработали, вставьте токен бота и нажмите «Сохранить».\n";
    } elseif ($missing === 'chat') {
        echo "Настройки сохранены. Telegram ещё не подключён: откройте своего бота, нажмите «Запустить» и затем кнопку «Подключить» на этой странице.\n";
    } else {
        echo $c['enabled'] ? "Настройки сохранены. Проверки выполняются каждые 5 минут.\n" : "Настройки сохранены. Оповещения выключены.\n";
    }
    exit(0);
}

/** Ищет чат, из которого писали боту, и запоминает его. Возвращает [найден, пояснение]. */
function alerts_locate_chat(array &$c): array
{
    [$ok, $res] = tg_call($c['token'], 'getUpdates', ['limit' => 50]);
    if (!$ok && is_string($res) && stripos($res, 'webhook') !== false) { // бот раньше использовался другой программой
        tg_call($c['token'], 'deleteWebhook', []);
        [$ok, $res] = tg_call($c['token'], 'getUpdates', ['limit' => 50]);
    }
    if (!$ok) {
        if (is_string($res) && stripos($res, 'unauthorized') !== false) {
            return [false, 'Telegram не принял токен. Нажмите «Сменить бота» и вставьте токен заново.'];
        }
        return [false, is_string($res) ? $res : 'Ошибка Telegram'];
    }
    $chat = null;
    foreach (is_array($res) ? $res : [] as $u) {
        $m = $u['message'] ?? ($u['channel_post'] ?? ($u['my_chat_member'] ?? null));
        if (isset($m['chat']['id'])) {
            $chat = $m['chat'];
        }
    }
    if (!$chat) {
        $bot = ($c['bot'] ?? '') !== '' ? '@' . $c['bot'] : 'вашего бота';
        return [false, "Бот пока не получил ни одного сообщения.\nОткройте $bot в Telegram, нажмите «Запустить» (или напишите любое слово) и повторите."];
    }
    $c['chat_id'] = (string) $chat['id'];
    $c['chat_name'] = mb_substr((string) ($chat['title'] ?? trim(($chat['first_name'] ?? '') . ' ' . ($chat['last_name'] ?? ''))), 0, 80);
    $c['enabled'] = true; // чат искали, чтобы получать оповещения: включаем сразу
    $c['want'] = true;
    alerts_cfg_write($c);
    return [true, 'Чат найден: ' . ($c['chat_name'] !== '' ? $c['chat_name'] : $c['chat_id']) . '.'];
}

function alerts_cfg_write(array $c): void
{
    file_put_contents(ALERT_CFG, json_encode($c, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
    chmod(ALERT_CFG, 0600);
}

function alerts_hello(): string
{
    [$ok, $res] = alerts_send('🖥 ' . gethostname() . "\n✅ Dewiar Server Panel подключена. Сюда будут приходить оповещения о сервере.");
    return $ok ? "Оповещения включены. В Telegram отправлено проверочное сообщение.\n"
        : "Оповещения включены, но проверочное сообщение не дошло: " . (is_string($res) ? $res : 'ошибка') . "\n";
}

function alerts_find_chat(): void
{
    $c = alerts_cfg();
    if ($c['token'] === '') {
        fail('Сначала вставьте токен бота и нажмите «Подключить».');
    }
    [$ok, $msg] = alerts_locate_chat($c);
    if (!$ok) {
        fail($msg);
    }
    echo $msg, "\n", alerts_hello();
    exit(0);
}

/** Подключение одним действием: проверяем токен, запоминаем бота и сразу ищем чат. */
function alerts_connect(): void
{
    $in = json_decode((string) stream_get_contents(STDIN), true) ?: [];
    $token = trim((string) ($in['token'] ?? ''));
    $c = alerts_cfg();
    if ($token === '' && $c['token'] === '') {
        fail('Вставьте токен бота: его присылает @BotFather после команды /newbot.');
    }
    if ($token !== '') {
        if (!preg_match('/^\d{6,12}:[A-Za-z0-9_\-]{30,60}$/', $token)) {
            fail('Токен бота выглядит неверно. Скопируйте его целиком из сообщения @BotFather, пример: 123456789:AAH...');
        }
        [$ok, $me] = tg_call($token, 'getMe', []);
        if (!$ok) {
            fail(is_string($me) && stripos($me, 'unauthorized') !== false ? 'Telegram не принял этот токен. Скопируйте его заново из сообщения @BotFather целиком, без пробелов.' : (string) $me);
        }
        if ($token !== $c['token']) {
            $c['chat_id'] = '';
            $c['chat_name'] = '';
            $c['enabled'] = false;
        }
        $c['token'] = $token;
        $c['bot'] = (string) ($me['username'] ?? '');
        alerts_cfg_write($c);
        echo 'Бот @', $c['bot'], " подключён.\n";
    }
    [$ok, $msg] = alerts_locate_chat($c);
    if ($ok) {
        echo $msg, "\n", alerts_hello();
        exit(0);
    }
    if (strpos($msg, 'пока не получил') === false) {
        fail($msg);
    }
    echo "Остался один шаг: откройте @", $c['bot'] ?? '', " в Telegram и нажмите «Запустить», затем вернитесь сюда и нажмите «Готово, я нажал „Запустить“».\n";
    exit(0);
}

function alerts_disconnect(): void
{
    $c = alerts_cfg();
    $c['token'] = $c['chat_id'] = '';
    $c['bot'] = $c['chat_name'] = '';
    $c['enabled'] = $c['want'] = false;
    alerts_cfg_write($c);
    echo "Telegram отключён. Правила оповещений сохранены.\n";
    exit(0);
}

function alerts_send(string $text): array
{
    $c = alerts_cfg();
    if ($c['token'] === '') {
        return [false, 'Telegram не подключён: вставьте токен бота и нажмите «Подключить».'];
    }
    if ($c['chat_id'] === '' && !alerts_locate_chat($c)[0]) { // чат ещё не найден: пробуем найти сами
        return [false, alerts_locate_chat($c)[1]];
    }
    return tg_call($c['token'], 'sendMessage', ['chat_id' => $c['chat_id'], 'text' => $text, 'disable_web_page_preview' => 'true']);
}

/** Доступна ли функция: действует лицензия или автор открыл функцию всем (файл POLICY). */
function license_allows(string $feature): bool
{
    $panel = is_file(PANEL_CFG) ? (array) (include PANEL_CFG) : [];
    $dir = (string) ($panel['data_dir'] ?? '/var/lib/dewiar-panel');
    $l = json_decode((string) @file_get_contents("$dir/license.json"), true);
    $status = is_array($l) ? (string) ($l['status'] ?? '') : '';
    // Действует — или центр ещё ни разу не ответил (закрытая сеть): тогда лицензия не мешает. Отказ от лицензии не в счёт.
    if ($status === 'active' || ($status === '' && !is_file("$dir/license-off"))) {
        return true;
    }
    $p = json_decode((string) @file_get_contents("$dir/cache-policy.json"), true);
    if (!is_array($p)) {
        $p = json_decode((string) @file_get_contents('/opt/dewiar-panel/POLICY'), true);
    }
    return !empty($p['free'][$feature]);
}

function alerts_run(): void
{
    $c = alerts_cfg();
    if (!$c['enabled'] || !license_allows('alerts')) {
        exit(0);
    }
    $r = $c['rules'];
    $st = json_decode((string) @file_get_contents(ALERT_STATE), true);
    $st = (is_array($st) ? $st : []) + ['keys' => [], 'mem' => 0, 'base' => 0];
    $now = time();
    $active = []; // ключ => [текст, через сколько секунд напомнить, сообщать ли о восстановлении]
    $sites = load_sites(true);

    if ($r['cert']['on']) {
        $seen = [];
        foreach ($sites as $s) {
            if (!$s['cert_info'] || isset($seen[$s['cert']])) {
                continue;
            }
            $seen[$s['cert']] = true;
            $days = (int) floor(($s['cert_info']['not_after'] - $now) / 86400);
            // Три сообщения на сертификат: за 3 дня, за 1 день и когда он истёк. Каждое приходит один раз.
            $stage = $days < 0 ? 'x' : ($days <= 1 ? '1' : ($days <= 3 ? '3' : null));
            if ($stage !== null) {
                $n = count($s['shared']) + 1;
                $wild = array_values(array_filter($s['cert_names'], function ($x) {
                    return $x[0] === '*';
                }));
                $name = $n > 1 ? ($wild[0] ?? $s['domain']) . " (общий для $n сайтов)" : $s['domain'];
                $text = $days < 0 ? "Сертификат $name истёк, сайты показывают предупреждение"
                    : ($days === 0 ? "Сертификат $name истекает сегодня" : "Сертификат $name истекает через $days дн.");
                $active['cert:' . ($n > 1 ? md5($s['cert']) : $s['domain']) . ":$stage"] = [$text, 60 * 86400, false];
            }
        }
    }
    if ($r['disk']['on']) {
        run(['df', '-P', '-x', 'tmpfs', '-x', 'devtmpfs', '-x', 'squashfs', '-x', 'overlay'], $o);
        foreach (array_slice(explode("\n", trim((string) $o)), 1) as $line) {
            $col = preg_split('/\s+/', $line);
            $pct = (int) ($col[4] ?? 0);
            if (isset($col[5]) && $pct >= $r['disk']['value']) {
                $active['disk:' . $col[5]] = ["Диск {$col[5]} заполнен на $pct%", 86400, true];
            }
        }
        foreach (sys_raid() as $md) { // зеркало дисков осталось без запаса: сообщаем сразу и напоминаем раз в неделю
            if ($md['have'] < $md['need'] && $md['sync'] === '') {
                $active['raid:' . $md['name']] = ["Зеркало дисков {$md['name']}" . ($md['mounts'] ? ' (' . implode(', ', $md['mounts']) . ')' : '')
                    . " работает на {$md['have']} из {$md['need']} дисков" . ($md['failed'] ? ', отказал ' . implode(', ', $md['failed']) : '')
                    . '. Если откажет ещё один, данные этого раздела пропадут. Подробности: «Безопасность» → «Проверка защиты».', 7 * 86400, true];
            }
        }
    }
    $mem = [];
    foreach (@file('/proc/meminfo') ?: [] as $line) {
        if (preg_match('/^(\w+):\s+(\d+)/', $line, $m)) {
            $mem[$m[1]] = (int) $m[2];
        }
    }
    $memPct = !empty($mem['MemTotal']) ? (int) round(100 * (1 - ($mem['MemAvailable'] ?? 0) / $mem['MemTotal'])) : 0;
    $st['mem'] = $memPct >= $r['mem']['value'] ? $st['mem'] + 1 : 0;
    if ($r['mem']['on'] && $st['mem'] >= 2) { // два замера подряд, чтобы не шуметь на коротких всплесках
        $active['mem'] = ["Оперативная память занята на $memPct%", 6 * 3600, true];
    }
    $load = sys_getloadavg() ?: [0, 0, 0];
    $cpus = max(1, preg_match_all('/^processor\s*:/m', (string) @file_get_contents('/proc/cpuinfo')));
    if ($r['load']['on'] && $load[1] >= $cpus * $r['load']['value']) {
        $active['load'] = ['Сервер перегружен: нагрузка ' . number_format($load[1], 1, ',', '') . " при $cpus ядрах", 3 * 3600, true];
    }
    // Сообщаем только о службах, которые панель видела работающими: включённая, но никогда не запускавшаяся служба
    // (например, неиспользуемые версии PHP от прежней панели) поломкой не считается.
    if (!isset($st['up'])) {
        $st['up'] = [];
        foreach (array_keys($st['keys']) as $k) { // прежние сообщения о таких службах убираем без «восстановлено»
            if (strpos((string) $k, 'service:') === 0) {
                unset($st['keys'][$k]);
            }
        }
    }
    foreach (list_services() as $sv) {
        $running = in_array($sv['active'], ['active', 'activating', 'reloading'], true);
        if ($running) {
            $st['up'][$sv['unit']] = $now;
        } elseif ($sv['enabled'] !== 'enabled') {
            unset($st['up'][$sv['unit']]); // службу выключили намеренно
        } elseif ($r['service']['on'] && isset($st['up'][$sv['unit']])) {
            $active['service:' . $sv['unit']] = ['Служба ' . preg_replace('/\.service$/', '', $sv['unit']) . ' не работает', 6 * 3600, true];
        }
    }
    if ($r['site']['on']) { // сайт считается упавшим после двух неудачных проверок подряд
        foreach (checks_read() as $dom => $rows) {
            $n = count($rows);
            if ($n >= 2 && $now - $rows[$n - 1][0] < 900 && check_state($rows[$n - 1])[0] === 'bad' && check_state($rows[$n - 2])[0] === 'bad') {
                $active["site:$dom"] = ["Сайт $dom не работает: " . mb_strtolower(check_state($rows[$n - 1])[1]), 6 * 3600, true];
            }
        }
    }
    foreach (nodes_alerts($now) as $k => $v) { // сервер из «Моих серверов» не ответил два раза подряд
        $active[$k] = $v;
    }
    foreach (snapauto_alerts($now) as $k => $v) { // слепок по расписанию не снялся или не выгрузился
        $active[$k] = $v;
    }
    foreach (own_alerts($now) as $k => $v) { // свои проверки: у каждой свой переключатель «сообщать в Telegram»
        $active[$k] = $v;
    }
    if ($r['queue']['on'] && ($exim = which(['exim4', 'exim']))) {
        run([$exim, '-bpc'], $o);
        if ((int) trim((string) $o) >= $r['queue']['value']) {
            $active['queue'] = ['В почтовой очереди ' . (int) trim((string) $o) . ' писем: возможна рассылка спама или проблемы с доставкой', 6 * 3600, true];
        }
    }
    if ($r['errors']['on'] || $r['traffic']['on']) {
        $hits = 0;
        $e5 = 0;
        $seen = [];
        foreach (load_sites(false) as $s) {
            $log = $s['access_log'] ?? null;
            if ($log && !isset($seen[$log])) {
                $seen[$log] = true;
                log_iter($log, $now - 300, 2097152, function ($ip, $ts, $url, $stt) use (&$hits, &$e5) {
                    $hits++;
                    $e5 += $stt >= 500 ? 1 : 0;
                });
            }
        }
        if ($r['errors']['on'] && $e5 >= $r['errors']['value']) {
            $active['errors'] = ["Сайты отдают ошибки: $e5 ответов 5xx за 5 минут", 3600, false];
        }
        if ($r['traffic']['on'] && $st['base'] > 0 && $hits >= 300 && $hits >= $st['base'] * $r['traffic']['value']) {
            $active['traffic'] = ["Аномальная активность: $hits запросов за 5 минут, обычно около " . (int) round($st['base']), 3600, false];
        }
        $st['base'] = $st['base'] > 0 ? 0.9 * $st['base'] + 0.1 * $hits : $hits;
    }
    if ($r['login']['on']) {
        $t = json_decode((string) @file_get_contents(THROTTLE), true);
        if (is_array($t) && ($t['until'] ?? 0) > $now) {
            $active['login'] = ['Пять неверных попыток входа в панель подряд, вход заблокирован на 5 минут', 3600, false];
        }
    }
    if ($r['update']['on'] && (int) date('G') === 10 && (int) date('i') < 5) {
        $cur = trim((string) @file_get_contents('/opt/dewiar-panel/VERSION'));
        run(['curl', '-fsSL', '-m', '8', 'https://raw.githubusercontent.com/dwr-git/dewiar-server-panel/main/VERSION?t=' . time()], $o);
        $latest = trim((string) $o);
        if (preg_match('/^\d+\.\d+\.\d+$/', $latest) && $cur !== '' && version_compare($latest, $cur, '>')) {
            $active["update:$latest"] = ["Вышла новая версия панели: $latest (установлена $cur). Обновление: раздел «Безопасность»", 7 * 86400, false];
        }
    }

    $lines = [];
    $keysBefore = $st['keys'];
    foreach ($active as $k => $a) {
        if (!isset($st['keys'][$k]) || $now - $st['keys'][$k]['t'] >= $a[1]) {
            $lines[] = '⚠️ ' . $a[0];
            $st['keys'][$k] = ['t' => $now, 'text' => $a[0], 'rec' => $a[2]];
        }
    }
    foreach ($st['keys'] as $k => $v) {
        if (!isset($active[$k])) {
            if (!empty($v['rec'])) {
                $lines[] = '✅ Больше не актуально: ' . $v['text'];
            }
            unset($st['keys'][$k]);
        }
    }
    // Новые письма в выбранных ящиках: отправитель и тема, без текста письма
    $mailBefore = $st['mail'] ?? [];
    if ($c['mailboxes'] && which(['doveadm'])) {
        $dec = function (string $v): string {
            $d = function_exists('iconv_mime_decode') ? @iconv_mime_decode($v, ICONV_MIME_DECODE_CONTINUE_ON_ERROR, 'UTF-8') : (function_exists('mb_decode_mimeheader') ? mb_decode_mimeheader($v) : $v);
            return mb_substr(trim((string) ($d !== false ? $d : $v)), 0, 160);
        };
        foreach ($c['mailboxes'] as $mb) {
            if (run(['doveadm', 'fetch', '-u', $mb, 'uid hdr.from hdr.subject', 'mailbox', 'INBOX', 'unseen'], $o) !== 0) {
                continue;
            }
            $recs = [];
            foreach (preg_split('/\f/', (string) $o) as $rec) {
                if (preg_match('/^uid:\s*(\d+)/m', $rec, $u)) {
                    preg_match('/^hdr\.from:\s*(.*)$/m', $rec, $f);
                    preg_match('/^hdr\.subject:\s*(.*)$/m', $rec, $sj);
                    $recs[(int) $u[1]] = [$dec($f[1] ?? ''), $dec($sj[1] ?? '')];
                }
            }
            $max = $recs ? max(array_keys($recs)) : 0;
            if (!isset($st['mail'][$mb])) { // первый запуск: запоминаем, что уже лежит в ящике, и не шлём старое
                $st['mail'][$mb] = $max;
                continue;
            }
            ksort($recs);
            $n = 0;
            foreach ($recs as $uid => $r) {
                if ($uid > $st['mail'][$mb] && $n++ < 5) {
                    $lines[] = "📧 $mb\nОт: " . ($r[0] !== '' ? $r[0] : 'не указан') . "\nТема: " . ($r[1] !== '' ? $r[1] : '(без темы)');
                }
            }
            $st['mail'][$mb] = max($st['mail'][$mb], $max);
        }
    }
    $st['last'] = $now;
    if ($lines) {
        [$ok, $res] = alerts_send('🖥 ' . gethostname() . "\n" . implode("\n", $lines));
        $st['last_error'] = $ok ? '' : (string) (is_string($res) ? $res : 'ошибка отправки');
        if (!$ok) { // не доставлено: оставляем прежний список, чтобы повторить при следующей проверке
            $st['keys'] = $keysBefore;
            $st['mail'] = $mailBefore;
        }
    }
    file_put_contents(ALERT_STATE, json_encode($st));
    chmod(ALERT_STATE, 0600);
    echo $lines ? implode("\n", $lines) . "\n" : "Новых событий нет.\n";
    exit(0);
}

/* ---------- Доступ к панели по домену с HTTPS, двухфакторный вход ---------- */

const PANEL_CFG    = '/etc/dewiar-panel/config.php';
const PANEL_LISTEN = '/etc/dewiar-panel/listen';
const PANEL_DOMAIN = '/etc/dewiar-panel/domain';
const PANEL_ACME   = '/var/www/dewiar-panel-acme';
const PANEL_UI     = 'dewiar-panel-ui.conf';

function panel_ui_conf(string $domain, array $opt, string $listen, bool $ssl): string
{
    $proxy = "        proxy_pass http://$listen;\n        proxy_set_header Host \$host;\n        proxy_set_header X-Real-IP \$remote_addr;\n"
        . "        proxy_set_header X-Forwarded-Proto \$scheme;\n        proxy_read_timeout 600s;\n        proxy_buffering off;\n";
    $acme = "    location ^~ /.well-known/acme-challenge/ { root " . PANEL_ACME . "; default_type text/plain; }\n";
    $head = "# Dewiar Server Panel: доступ к панели по домену. Файл создаётся панелью.\n";
    if (!$ssl) {
        return $head . "server {\n" . ngx_listen((string) $opt['listen80']) . "    server_name $domain;\n$acme    location / {\n$proxy    }\n}\n";
    }
    return $head . "server {\n" . ngx_listen((string) $opt['listen80']) . "    server_name $domain;\n$acme    location / { return 301 https://\$host\$request_uri; }\n}\n"
        . "server {\n" . ngx_listen((string) $opt['listen443'], true) . "    server_name $domain;\n    ssl_certificate " . SSL_DIR . "/panel.crt;\n    ssl_certificate_key " . SSL_DIR . "/panel.key;\n"
        . "    client_max_body_size 64m;\n    add_header Strict-Transport-Security \"max-age=15552000\" always;\n    location / {\n$proxy    }\n}\n";
}

/**
 * Что нужно, чтобы подключить панель к доменному имени: какую запись создать у регистратора и видна ли она уже.
 * Ничего не меняет. state: '' (имя не задано), bad, taken, none (записи нет), ok (указывает на этот сервер),
 * private (адрес домашней сети), other (чужой адрес), unknown (свой внешний адрес определить не удалось).
 */
function panel_domain_check(string $domain): array
{
    $domain = strtolower(trim($domain));
    [$lan, $behind] = lan_ip4();
    $pub = public_ip4();
    $out = ['domain' => '', 'public_ip' => $pub, 'lan_ip' => (string) ($lan[0] ?? ''), 'behind' => (bool) $behind, 'state' => '', 'ips' => [], 'aaaa' => [],
        'name' => '', 'zone' => '', 'zone_here' => false, 'zone_same' => false];
    if ($domain === '') {
        return $out;
    }
    $out['domain'] = $domain;
    if (!preg_match(DOMAIN_RE, $domain) || $domain[0] === '*' || substr_count($domain, '.') < 1) {
        return ['state' => 'bad'] + $out;
    }
    $sites = site_options()['domains'];
    // Зона — домен, в записях которого создаётся имя. Если на сервере есть сайт с таким окончанием, это он; иначе два последних слова.
    $labels = explode('.', $domain);
    $zone = implode('.', array_slice($labels, -2));
    foreach ($sites as $s) {
        $s = (string) $s;
        if ($s !== $domain && substr($domain, -strlen($s) - 1) === '.' . $s && strlen($s) > strlen($zone)) {
            $zone = $s;
        }
    }
    $out['zone'] = $zone;
    $out['name'] = $domain === $zone ? '@' : substr($domain, 0, -strlen($zone) - 1);
    $out['zone_here'] = in_array($zone, $sites, true);
    $zoneIps = array_column(@dns_get_record($zone, DNS_A) ?: [], 'ip');
    $out['zone_same'] = $pub !== '' && in_array($pub, $zoneIps, true);
    if ($pub === '' && $zoneIps && $out['zone_here']) { // свой адрес узнать не удалось, но сайт этой зоны работает на этом сервере: адрес тот же
        $out['public_ip'] = $pub = (string) $zoneIps[0];
        $out['zone_same'] = true;
    }
    if (in_array($domain, $sites, true) && $domain !== trim((string) @file_get_contents(PANEL_DOMAIN))) {
        return ['state' => 'taken'] + $out;
    }
    $out['ips'] = array_values(array_unique(array_column(@dns_get_record($domain, DNS_A) ?: [], 'ip')));
    $out['aaaa'] = array_values(array_unique(array_column(@dns_get_record($domain, DNS_AAAA) ?: [], 'ipv6')));
    $out['state'] = panel_domain_state($pub, $out['ips']);
    return $out;
}

/** Куда указывает имя относительно этого сервера: по его внешнему адресу и адресам из A-записей. */
function panel_domain_state(string $pub, array $ips): string
{
    if (!$ips) {
        return 'none';
    }
    if ($pub !== '' && in_array($pub, $ips, true)) {
        return 'ok';
    }
    if (!array_filter($ips, function ($x) {
        return filter_var($x, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    })) {
        return 'private';
    }
    return $pub === '' ? 'unknown' : 'other';
}

function panel_domain_set(string $domain): void
{
    $domain = strtolower(trim($domain));
    if (!preg_match(DOMAIN_RE, $domain) || $domain[0] === '*') {
        fail('Укажите домен без маски, например: panel.example.com');
    }
    if (!is_executable(ACME)) {
        fail('acme.sh, который выпускает сертификаты, не установлен. Поставьте его кнопкой: «Сервер» → «Компоненты».');
    }
    $opt = site_options();
    if (!$opt['conf_dir']) {
        fail("В nginx.conf не найден каталог для дополнительных сайтов.\nДобавьте в блок http строку: include /etc/nginx/conf.d/*.conf; и создайте этот каталог.");
    }
    $current = trim((string) @file_get_contents(PANEL_DOMAIN));
    if ($domain !== $current && in_array($domain, $opt['domains'], true)) {
        fail('Этот домен уже занят одним из сайтов на сервере. Выберите отдельное имя, например panel.' . $domain);
    }
    if (!@dns_get_record($domain, DNS_A) && !@dns_get_record($domain, DNS_AAAA) && gethostbyname($domain) === $domain) {
        fail("Домен $domain пока не найден в DNS.\nКакую запись создать и видна ли она уже, показано в «Настройки» → «Адрес панели»: впишите имя в поле.\nСоздайте у регистратора A-запись на внешний адрес сервера, подождите 5–30 минут и повторите.");
    }
    $listen = trim((string) @file_get_contents(PANEL_LISTEN));
    if (!preg_match('/^[0-9a-f.:\[\]]+:\d+$/i', $listen)) {
        fail('Не удалось определить адрес, на котором работает панель.');
    }
    if (!is_dir(PANEL_ACME)) {
        mkdir(PANEL_ACME, 0755, true);
    }
    if (!is_dir(SSL_DIR)) {
        mkdir(SSL_DIR, 0700, true);
    }
    $conf = $opt['conf_dir'] . '/' . PANEL_UI;
    $old = is_file($conf) ? file_get_contents($conf) : null;
    $restore = function () use ($conf, $old) {
        if ($old === null) {
            @unlink($conf);
        } else {
            file_put_contents($conf, $old);
        }
        nginx_test_reload();
    };
    file_put_contents($conf, panel_ui_conf($domain, $opt, $listen, false));
    $err = nginx_test_reload();
    if ($err !== null && strpos($err, '[::]') !== false && !is_file(NO_IPV6)) {
        @file_put_contents(NO_IPV6, date('c') . "\n" . $err);
        file_put_contents($conf, panel_ui_conf($domain, $opt, $listen, false));
        $err = nginx_test_reload();
    }
    if ($err !== null) {
        $restore();
        fail("nginx не принял настройки, изменения отменены:\n$err");
    }
    echo "Шаг 1 из 3: домен $domain подключён к панели.\n";
    $dnsHint = dns_precheck($domain);
    $rc = run([ACME, '--home', ACME_HOME, '--issue', '--server', 'letsencrypt', '-w', PANEL_ACME, '-d', $domain], $out);
    if ($rc !== 0 && $rc !== 2) {
        $restore();
        fail("Let's Encrypt не выдал сертификат, изменения отменены.\n" . ($dnsHint !== '' ? $dnsHint : 'Чаще всего домен указывает не на этот сервер или порт 80 закрыт снаружи.') . "\n\n$out");
    }
    echo "Шаг 2 из 3: сертификат получен.\n";
    install_cert($domain, SSL_DIR . '/panel.crt', SSL_DIR . '/panel.key');
    file_put_contents($conf, panel_ui_conf($domain, $opt, $listen, true));
    if (($err = nginx_test_reload()) !== null) {
        file_put_contents($conf, panel_ui_conf($domain, $opt, $listen, false));
        nginx_test_reload();
        fail("nginx не принял настройки HTTPS, панель оставлена на HTTP по домену:\n$err");
    }
    file_put_contents(PANEL_DOMAIN, $domain);
    echo "Шаг 3 из 3: HTTPS включён.\n\nПанель доступна по адресу https://$domain\nСертификат будет продлеваться автоматически.\nПрежний адрес http://$listen продолжает работать внутри вашей сети.\n";
    exit(0);
}

function panel_domain_off(): void
{
    $opt = site_options();
    $conf = ($opt['conf_dir'] ?? '') . '/' . PANEL_UI;
    if (!$opt['conf_dir'] || !is_file($conf)) {
        @unlink(PANEL_DOMAIN);
        fail('Доступ по домену не был настроен.');
    }
    $old = file_get_contents($conf);
    unlink($conf);
    if (($err = nginx_test_reload()) !== null) {
        file_put_contents($conf, $old);
        fail("nginx не принял настройки, изменения отменены:\n$err");
    }
    @unlink(PANEL_DOMAIN);
    $self = trim((string) @file_get_contents(PANEL_HTTPS));
    echo 'Доступ по домену отключён. Панель открывается по адресу ', $self !== '' ? "https://$self" : 'http://' . trim((string) @file_get_contents(PANEL_LISTEN)), "\n";
    exit(0);
}

/* ---------- HTTPS по адресу сервера, без домена: свой (самоподписанный) сертификат ---------- */

/*
 * Зачем. Сразу после установки панель отвечает по HTTP, и пароль идёт по сети открыто, пока не подключён домен.
 * Этот режим шифрует соединение без домена: nginx принимает HTTPS на прежнем адресе и порту со своим сертификатом
 * и передаёт запросы панели, а сама панель начинает слушать только этот сервер (127.0.0.1).
 *
 * Чего он не даёт. Сертификат никем не заверен, поэтому браузер при первом входе предупредит о нём. Убедиться, что это
 * ваш сервер, можно по отпечатку сертификата, который панель показывает при включении. Полноценный сертификат даёт домен.
 *
 * Запускать только из терминала или установщика: режим перезапускает службу панели, и вызов из самой панели оборвал бы сам себя.
 */
const PANEL_HTTPS      = '/etc/dewiar-panel/https';  // «адрес:порт» HTTPS со своим сертификатом, пока режим включён
const PANEL_HTTPS_CONF = 'dewiar-panel-https.conf';
const PANEL_UNIT       = '/etc/systemd/system/dewiar-panel.service';

/** Переключает адрес, на котором слушает служба панели, и ждёт, пока она ответит. */
function panel_relisten(string $from, string $to): bool
{
    $unit = (string) @file_get_contents(PANEL_UNIT);
    if (strpos($unit, " -S $from ") === false) {
        return false;
    }
    file_put_contents(PANEL_UNIT, str_replace(" -S $from ", " -S $to ", $unit));
    file_put_contents(PANEL_LISTEN, $to . "\n");
    run(['systemctl', 'daemon-reload'], $o);
    run(['systemctl', 'restart', 'dewiar-panel'], $o);
    [$host, $port] = explode(':', $to);
    for ($i = 0; $i < 40; $i++) { // служба поднимается за секунду-две
        if ($s = @fsockopen($host, (int) $port, $en, $es, 1)) {
            fclose($s);
            return true;
        }
        usleep(250000);
    }
    return false;
}

/** Если панель открыта ещё и по домену, её настройка nginx должна вести на новый внутренний адрес. */
function panel_domain_repoint(string $from, string $to): void
{
    $conf = (string) (site_options()['conf_dir'] ?? '') . '/' . PANEL_UI;
    if (is_file($conf)) {
        file_put_contents($conf, str_replace("proxy_pass http://$from;", "proxy_pass http://$to;", (string) file_get_contents($conf)));
    }
}

function panel_https_fingerprint(): string
{
    run(['openssl', 'x509', '-in', SSL_DIR . '/panel-self.crt', '-noout', '-fingerprint', '-sha256'], $o);
    return preg_match('/=([0-9A-F:]{95})/i', (string) $o, $m) ? $m[1] : '';
}

function panel_https_on(): void
{
    if (trim((string) @file_get_contents(PANEL_HTTPS)) !== '') {
        fail('HTTPS по адресу сервера уже включён: https://' . trim((string) file_get_contents(PANEL_HTTPS)));
    }
    $listen = trim((string) @file_get_contents(PANEL_LISTEN));
    if (!preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/', $listen, $m) || strpos($m[1], '127.') === 0) {
        fail('Панель слушает только этот сервер или адрес записан в неизвестном виде (' . $listen . '). Режим рассчитан на панель, открытую по IPv4-адресу сервера.');
    }
    [$all, $bind, $port] = $m;
    $opt = site_options();
    if (!which(['openssl']) || !$opt['conf_dir']) {
        fail(!$opt['conf_dir'] ? 'В nginx.conf не найден каталог для дополнительных сайтов: добавьте в блок http строку include /etc/nginx/conf.d/*.conf;' : 'На сервере нет программы openssl: установите пакет openssl.');
    }
    if (strpos((string) @file_get_contents(PANEL_UNIT), " -S $listen ") === false) {
        fail('В описании службы панели не найден её адрес. Обновите панель командой dewiar-panel update и повторите.');
    }
    if (!is_dir(SSL_DIR)) {
        mkdir(SSL_DIR, 0700, true);
    }
    $crt = SSL_DIR . '/panel-self.crt';
    $key = SSL_DIR . '/panel-self.key';
    $rc = run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '825', '-keyout', $key, '-out', $crt, '-subj', "/CN=$bind", '-addext', "subjectAltName=IP:$bind"], $o);
    if ($rc !== 0 || !is_file($crt)) {
        fail("Не удалось создать сертификат:\n" . trim((string) $o));
    }
    chmod($key, 0600);
    $inner = "127.0.0.1:$port";
    $conf = $opt['conf_dir'] . '/' . PANEL_HTTPS_CONF;
    $back = function (string $why) use ($listen, $inner, $conf): void { // возврат к прежнему состоянию
        @unlink($conf);
        panel_domain_repoint($inner, $listen);
        nginx_test_reload();
        panel_relisten($inner, $listen);
        fail("HTTPS включить не удалось, всё возвращено: панель снова открывается по адресу http://$listen\n$why");
    };
    if (!panel_relisten($listen, $inner)) {
        $back('Служба панели не ответила на внутреннем адресе.');
    }
    panel_domain_repoint($listen, $inner);
    file_put_contents($conf, "# Dewiar Server Panel: HTTPS по адресу сервера со своим сертификатом. Файл создаётся панелью.\nserver {\n    listen $bind:$port ssl;\n    server_name _;\n"
        . "    ssl_certificate $crt;\n    ssl_certificate_key $key;\n    client_max_body_size 64m;\n    error_page 497 =301 https://\$host:\$server_port\$request_uri;\n    location / {\n"
        . "        proxy_pass http://$inner;\n        proxy_set_header Host \$http_host;\n        proxy_set_header X-Real-IP \$remote_addr;\n        proxy_set_header X-Forwarded-Proto https;\n"
        . "        proxy_read_timeout 600s;\n        proxy_buffering off;\n    }\n}\n");
    if (($err = nginx_test_reload()) !== null) {
        $back("nginx не принял настройки:\n$err");
    }
    $ok = false;
    for ($i = 0; $i < 20 && !$ok; $i++) { // проверяем делом: панель должна ответить по HTTPS
        $ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
        if ($s = @stream_socket_client("ssl://$bind:$port", $en, $es, 2, STREAM_CLIENT_CONNECT, $ctx)) {
            fwrite($s, "GET /?p=login HTTP/1.0\r\nHost: $bind:$port\r\n\r\n");
            $ok = strpos((string) fgets($s), 'HTTP/') === 0;
            fclose($s);
        }
        $ok || usleep(250000);
    }
    if (!$ok) {
        $back('Панель не ответила по HTTPS после включения.');
    }
    file_put_contents(PANEL_HTTPS, "$bind:$port\n");
    echo "HTTPS включён. Панель открывается по адресу https://$bind:$port\n";
    echo "Сертификат свой, не заверенный: при первом входе браузер предупредит о нём. Это ожидаемо; соединение при этом зашифровано.\n";
    echo 'Отпечаток сертификата (SHA-256), чтобы убедиться, что это ваш сервер: ', panel_https_fingerprint(), "\n";
    echo "По прежнему адресу http://$bind:$port браузер будет перенаправлен на HTTPS. Отключить: dewiar-panel https-off\n";
    exit(0);
}

function panel_https_off(): void
{
    $pub = trim((string) @file_get_contents(PANEL_HTTPS));
    if (!preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/', $pub, $m)) {
        fail('HTTPS по адресу сервера не включён.');
    }
    $inner = "127.0.0.1:{$m[2]}";
    $conf = (string) (site_options()['conf_dir'] ?? '') . '/' . PANEL_HTTPS_CONF;
    $old = is_file($conf) ? (string) file_get_contents($conf) : '';
    @unlink($conf);
    panel_domain_repoint($inner, $pub);
    if (($err = nginx_test_reload()) !== null) {
        $old !== '' && file_put_contents($conf, $old);
        panel_domain_repoint($pub, $inner);
        fail("nginx не принял настройки, HTTPS оставлен включённым:\n$err");
    }
    if (!panel_relisten($inner, $pub)) {
        fail("Служба панели не ответила по адресу $pub. Проверьте: dewiar-panel status");
    }
    @unlink(PANEL_HTTPS);
    echo "HTTPS по адресу сервера отключён. Панель открывается по адресу http://$pub\n";
    exit(0);
}

function panel_cfg_update(callable $fn): void
{
    $c = require PANEL_CFG;
    if (!is_array($c)) {
        fail('Файл настроек панели повреждён.');
    }
    $c = $fn($c);
    file_put_contents(PANEL_CFG, "<?php\nreturn " . var_export($c, true) . ";\n");
    @chgrp(PANEL_CFG, 'dewiar-panel');
    chmod(PANEL_CFG, 0640);
    if (function_exists('opcache_invalidate')) {
        @opcache_invalidate(PANEL_CFG, true);
    }
}

/* ---------- Защита сервера: проверка, файрвол, блокировки, автообновления ---------- */

const RISKY_PORTS = [3306 => 'MySQL', 5432 => 'PostgreSQL', 6379 => 'Redis', 11211 => 'Memcached', 27017 => 'MongoDB', 9200 => 'Elasticsearch', 2375 => 'Docker API', 5984 => 'CouchDB'];

/** Порты, открытые не только для самого сервера: [[proto, port, addr, process], ...]. */
function listening_ports(): array
{
    $res = [];
    foreach (['t' => 'tcp', 'u' => 'udp'] as $flag => $proto) {
        run(['ss', '-H', '-ln' . $flag . 'p'], $out);
        foreach (explode("\n", (string) $out) as $line) {
            $c = preg_split('/\s+/', trim($line));
            $local = $c[$proto === 'tcp' ? 3 : 3] ?? '';
            if (!preg_match('/^(.*):(\d+)$/', $local, $m)) {
                continue;
            }
            $addr = trim($m[1], '[]');
            $addr = preg_replace('/%.*$/', '', $addr);
            if ($addr === '::1' || strpos($addr, '127.') === 0) {
                continue;
            }
            preg_match('/users:\(\("([^"]+)"/', $line, $pm);
            $res["$proto:{$m[2]}"] = ['proto' => $proto, 'port' => (int) $m[2], 'addr' => $addr === '*' || $addr === '0.0.0.0' || $addr === '::' ? 'все адреса' : $addr, 'proc' => $pm[1] ?? ''];
        }
    }
    usort($res, function ($a, $b) {
        return [$a['proto'], $a['port']] <=> [$b['proto'], $b['port']];
    });
    return $res;
}

function sshd_conf(): array
{
    $bin = which(['sshd']);
    $out = '';
    if ($bin) {
        run([$bin, '-T'], $out);
    }
    $get = function (string $k) use ($out): ?string {
        return preg_match('/^' . $k . '\s+(\S+)/mi', (string) $out, $m) ? strtolower($m[1]) : null;
    };
    preg_match_all('/^port\s+(\d+)/mi', (string) $out, $pm);
    return ['installed' => (bool) $bin, 'root' => $get('permitrootlogin'), 'password' => $get('passwordauthentication'), 'ports' => array_map('intval', $pm[1] ?: [22])];
}

function ssh_failures(): array
{
    $text = '';
    if (which(['journalctl'])) {
        run(['journalctl', '-u', 'ssh', '-u', 'sshd', '--since', '24 hours ago', '--no-pager', '-o', 'cat', '-n', '40000'], $text);
    }
    if (strpos((string) $text, 'sshd') === false && is_readable('/var/log/auth.log')) {
        $h = fopen('/var/log/auth.log', 'r');
        $size = (int) (fstat($h)['size'] ?? 0);
        fseek($h, max(0, $size - 4194304));
        $text = (string) stream_get_contents($h);
        fclose($h);
    }
    preg_match_all('/(?:Failed password|Invalid user|authentication failure).*?(?:from|rhost=)\s*(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{3,39})/i', (string) $text, $m);
    $ips = array_count_values($m[1] ?? []);
    return ['count' => count($m[1] ?? []), 'top' => top_n($ips, 8)];
}

function fw_status(): array
{
    if (!which(['ufw'])) {
        return ['tool' => null, 'active' => false, 'rules' => [], 'pending' => false];
    }
    $rc = run(['ufw', 'status'], $out);
    $rules = [];
    foreach (explode("\n", (string) $out) as $line) {
        if (preg_match('/^(\S.*?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?: IN)?\s{2,}(.+)$/', trim($line), $m)) {
            $rules[] = ['to' => $m[1], 'action' => $m[2], 'from' => trim($m[3])];
        }
    }
    run(['systemctl', 'is-active', 'dewiar-fw-rollback.timer'], $t);
    return ['tool' => 'ufw', 'active' => (bool) preg_match('/^Status:\s*active/mi', (string) $out), 'rules' => $rules, 'pending' => trim((string) $t) === 'active',
        'error' => $rc !== 0 ? mb_substr(trim((string) $out), 0, 300) : ''];
}

/**
 * Почему не запускается ufw: он работает через программу iptables и отказывает, если та не отвечает.
 * Возвращает [вид, объяснение]: none — iptables нет; link — ссылка ведёт в никуда; run — есть, но не запускается; other — iptables исправна.
 */
function fw_diag(array $paths = ['/usr/sbin/iptables', '/sbin/iptables']): array
{
    foreach ($paths as $p) {
        if (!is_link($p) && !file_exists($p)) {
            continue;
        }
        if (!file_exists($p)) { // ссылка есть, а того, на что она указывает, нет
            $chain = [$p];
            for ($i = 0, $t = $p; $i < 5 && is_link($t); $i++) {
                $n = (string) readlink($t);
                $t = $n !== '' && $n[0] === '/' ? $n : dirname($t) . '/' . $n;
                $chain[] = $t;
            }
            return ['link', 'Программа iptables — это ссылка, которая ведёт в никуда: ' . implode(' → ', $chain) . ' (последнего файла нет).'];
        }
        $rc = run([$p, '-V'], $o);
        if ($rc !== 0 && preg_match('/initialize nft|Protocol not supported|can.t initialize iptables table/i', (string) $o)) {
            return ['kernel', "Программа $p есть, но ядро системы не даёт ей доступ к фильтру соединений. Её ответ: " . mb_substr(trim((string) preg_replace('/\s+/', ' ', (string) $o)), 0, 200) . "\n" . fw_diag_kernel()];
        }
        return $rc !== 0
            ? ['run', "Программа $p есть, но не запускается (код $rc): " . mb_substr(trim((string) $o), 0, 300)]
            : ['other', "Сама программа iptables исправна ($p отвечает: " . mb_substr(trim((string) $o), 0, 80) . '), причина в другом.'];
    }
    return ['none', 'На сервере нет программы iptables, а ufw работает через неё.'];
}

/** Почему ядро не подключает фильтр соединений: по признакам, которые можно проверить, ничего не меняя. */
function fw_diag_kernel(string $root = ''): string
{
    $rel = trim((string) @file_get_contents("$root/proc/sys/kernel/osrelease"));
    $how = 'Перезагрузите сервер: «Сервер» → «Службы», внизу страницы «Перезагрузить сервер». После перезагрузки включите файрвол снова.';
    if (trim((string) @file_get_contents("$root/proc/sys/kernel/modules_disabled")) === '1') {
        return 'Причина: в системе запрещена загрузка модулей ядра (kernel.modules_disabled = 1). Запрет действует до перезагрузки и включается настройкой в /etc/sysctl.conf или /etc/sysctl.d: пока она там, файрвол работать не будет.';
    }
    if ($rel !== '' && !is_dir("$root/lib/modules/$rel")) {
        return "Причина: сервер работает на ядре $rel, а его модулей на диске уже нет (папки /lib/modules/$rel нет). Так бывает, когда систему обновили, а сервер после этого не перезагрузили. $how";
    }
    if (is_file("$root/var/run/reboot-required")) {
        return "Вероятная причина: система обновлена и ждёт перезагрузки. $how";
    }
    return 'Причину панель определить не смогла: модули ядра ' . ($rel !== '' ? "$rel " : '') . 'на месте, загрузка модулей разрешена, перезагрузки система не просит.';
}

/** Проверка до включения: запускается ли ufw вообще. Что можно починить безопасно, чинит. Пустая строка — всё в порядке. */
function fw_preflight(bool $fix): string
{
    if (run(['ufw', 'status'], $out) === 0) {
        return '';
    }
    [$kind, $why] = fw_diag();
    if ($kind === 'other' && which(['python3']) && run(['python3', '-c', 'import ufw.common as c; print(c.iptables_dir)'], $dir) === 0
        && preg_match('~^/[\w./-]+$~', trim((string) $dir)) && !in_array(rtrim(trim((string) $dir), '/'), ['/usr/sbin', '/sbin'], true)) {
        // ufw собран с другим каталогом: он ищет iptables не там, где она лежит
        [$k2, $w2] = fw_diag([rtrim(trim((string) $dir), '/') . '/iptables']);
        if ($k2 !== 'other') {
            $why = 'ufw ищет iptables в каталоге ' . trim((string) $dir) . '. ' . $w2;
        }
    }
    $apt = which(['apt-get']) !== null && !rpm_os();
    if ($fix && $kind === 'kernel' && which(['modprobe'])) { // подключить штатный модуль ядра безопасно: это то же, что ядро сделало бы само
        run(['modprobe', 'nfnetlink'], $o);
        run(['modprobe', 'nf_tables'], $o);
        if (run(['ufw', 'status'], $out) === 0) {
            echo "Подключён модуль ядра nf_tables, ufw запускается.\n";
            return '';
        }
    }
    if ($fix && $apt && in_array($kind, ['none', 'link'], true)) {
        putenv('DEBIAN_FRONTEND=noninteractive');
        if ($kind === 'link' && which(['update-alternatives'])) {
            echo "Ссылка на программу iptables ведёт в никуда. Возвращаю выбор системы по умолчанию.\n";
            run(['update-alternatives', '--auto', 'iptables'], $o);
            run(['update-alternatives', '--auto', 'ip6tables'], $o);
        }
        if (fw_diag()[0] !== 'other') {
            echo "Устанавливаю пакет iptables: без него файрвол не работает.\n";
            run(['apt-get', 'install', '-y', '--reinstall', 'iptables'], $o);
        }
        if (run(['ufw', 'status'], $out) === 0) {
            echo "Исправлено, ufw запускается.\n";
            return '';
        }
        [$kind, $why] = fw_diag();
    }
    return "Программа файрвола ufw на этом сервере не запускается. Её ответ:\n  " . mb_substr(trim((string) $out), 0, 300) . "\n$why";
}

/** Какие порты оставить открытыми при включении файрвола: всё, что слушает сейчас, кроме баз данных. */
function fw_plan(): array
{
    $allow = [];
    $close = [];
    foreach (listening_ports() as $p) {
        if (isset(RISKY_PORTS[$p['port']]) && $p['proto'] === 'tcp') {
            $close[] = $p + ['name' => RISKY_PORTS[$p['port']]];
        } else {
            $allow[] = $p;
        }
    }
    foreach (sshd_conf()['ports'] as $port) { // SSH остаётся открытым в любом случае
        $allow["ssh$port"] = ['proto' => 'tcp', 'port' => $port, 'addr' => 'все адреса', 'proc' => 'sshd'];
    }
    $uniq = [];
    foreach ($allow as $p) {
        $uniq["{$p['proto']}:{$p['port']}"] = $p;
    }
    $bridges = fw_bridges();
    $peers = [];
    if ($close) {
        run(['ss', '-H', '-tn', 'state', 'established'], $est);
        $peers = fw_peers_parse((string) $est, fw_own_addrs(), $bridges, array_column($close, 'name', 'port'));
    }
    return ['allow' => array_values($uniq), 'close' => $close, 'bridges' => array_keys($bridges), 'peers' => $peers];
}

/** Мосты Docker с их сетями: [имя => [адрес, длина маски]]. Контейнеры на них — программы этого же сервера. */
function fw_bridges(): array
{
    run(['ip', '-o', '-4', 'addr', 'show'], $out);
    $res = [];
    foreach (explode("\n", (string) $out) as $l) {
        if (preg_match('/^\d+:\s+(docker\d+|br-[0-9a-f]{12})\s+inet\s+(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})\b/', $l, $m)) {
            $res[$m[1]] = [$m[2], (int) $m[3]];
        }
    }
    return $res;
}

/** Собственные адреса сервера: подключение с них — это сам сервер, файрвол его не касается. */
function fw_own_addrs(): array
{
    run(['ip', '-o', 'addr', 'show'], $out);
    preg_match_all('/\sinet6?\s+([0-9a-fA-F:.]+)\//', (string) $out, $m);
    return array_values(array_unique(array_map('strtolower', $m[1])));
}

function fw_in_net(string $ip, string $net, int $bits): bool
{
    $a = ip2long($ip);
    $n = ip2long($net);
    if ($a === false || $n === false || $bits < 1 || $bits > 32) {
        return false;
    }
    $mask = -1 << (32 - $bits);
    return ($a & $mask) === ($n & $mask);
}

/**
 * Кто сейчас подключён к портам, которые файрвол закроет, не с самого сервера.
 * $ss — вывод «ss -H -tn state established»; $ports — [порт => название]. Возвращает [[port, name, ip, kind]], kind: docker | lan | net.
 */
function fw_peers_parse(string $ss, array $own, array $bridges, array $ports): array
{
    $res = [];
    foreach (explode("\n", $ss) as $line) {
        $c = preg_split('/\s+/', trim($line));
        if (count($c) < 4 || !preg_match('/^(.+):(\d+)$/', $c[count($c) - 2], $l) || !preg_match('/^(.+):\d+$/', $c[count($c) - 1], $r) || !isset($ports[(int) $l[2]])) {
            continue;
        }
        $ip = strtolower((string) preg_replace('/%.*$/', '', trim($r[1], '[]')));
        $ip = strpos($ip, '::ffff:') === 0 ? substr($ip, 7) : $ip;
        if ($ip === '::1' || strpos($ip, '127.') === 0 || in_array($ip, $own, true) || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            continue;
        }
        $kind = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false ? 'lan' : 'net';
        foreach ($bridges as $b) {
            if (fw_in_net($ip, $b[0], $b[1])) {
                $kind = 'docker';
            }
        }
        $res[(int) $l[2] . '|' . $ip] = ['port' => (int) $l[2], 'name' => (string) $ports[(int) $l[2]], 'ip' => $ip, 'kind' => $kind];
    }
    return array_values($res);
}

/**
 * Как сейчас отвечают сайты, если спросить их у самого сервера: [домен => код ответа]. Запросы идут пачками, чтобы сотня сайтов
 * проверялась за секунды; $deadline — момент, после которого новые пачки не начинаются.
 */
function fw_probe_sites(?array $only = null, float $deadline = 0.0): array
{
    $jobs = [];
    foreach (load_sites(false) as $s) {
        $d = (string) ($s['domain'] ?? '');
        if ($d === '' || $d === '_' || strpos($d, '*') !== false || ($only !== null && !in_array($d, $only, true)) || isset($jobs[$d])) {
            continue;
        }
        $ssl = !empty($s['ssl']);
        $ip = '127.0.0.1';
        foreach ((array) ($s['listens'] ?? []) as $l) {
            if ($l[1] === $ssl && preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $l[0], $m)) {
                $ip = $m[1];
                break;
            }
        }
        $port = $ssl ? 443 : 80;
        $jobs[$d] = ['curl', '-q', '-s', '-k', '--max-time', '12', '--connect-timeout', '4', '-A', 'DewiarPanel-Firewall/1.0', '--resolve', "$d:$port:$ip",
            '-o', '/dev/null', '-w', '%{http_code}', ($ssl ? 'https' : 'http') . "://$d/"];
        if (count($jobs) >= 300) {
            break;
        }
    }
    $res = [];
    foreach (array_chunk($jobs, 12, true) as $chunk) {
        if ($deadline > 0 && microtime(true) > $deadline) {
            break;
        }
        $run = [];
        foreach ($chunk as $d => $cmd) {
            $p = @proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, '/', ['PATH' => (string) getenv('PATH'), 'LC_ALL' => 'C']);
            if (is_resource($p)) {
                $run[$d] = [$p, $pipes[1]];
            }
        }
        foreach ($run as $d => $x) {
            $res[$d] = (int) trim((string) stream_get_contents($x[1]));
            fclose($x[1]);
            proc_close($x[0]);
        }
    }
    return $res;
}

/** Оценка ответа сайта: 2 — отвечает (2xx, 3xx), 1 — отвечает отказом (4xx), 0 — ошибка сервера или молчание. */
function fw_rank(int $code): int
{
    return $code >= 200 && $code < 400 ? 2 : ($code >= 400 && $code < 500 ? 1 : 0);
}

/** Сайты, которые стали отвечать хуже: [домен => [было, стало]]. */
function fw_worse(array $before, array $after): array
{
    $bad = [];
    foreach ($after as $d => $code) {
        if (isset($before[$d]) && fw_rank((int) $code) < fw_rank((int) $before[$d])) {
            $bad[$d] = [(int) $before[$d], (int) $code];
        }
    }
    return $bad;
}

/**
 * CrowdSec — другая защита от подбора паролей: служба crowdsec замечает атаки, а блокирует адреса отдельная служба
 * crowdsec-firewall-bouncer. Панель засчитывает их наравне с fail2ban и второй механизм поверх не предлагает.
 */
function crowdsec_status(): array
{
    if (!which(['cscli']) && !which(['crowdsec'])) {
        return ['installed' => false, 'active' => false, 'bouncer' => false, 'bans' => [], 'count' => 0];
    }
    run(['systemctl', 'is-active', 'crowdsec'], $act);
    run(['systemctl', 'is-active', 'crowdsec-firewall-bouncer'], $bn);
    $active = trim((string) $act) === 'active';
    $bans = [];
    if ($active && which(['cscli']) && run(['cscli', 'decisions', 'list', '-o', 'json', '--limit', '200'], $out) === 0) {
        $list = json_decode((string) $out, true);
        foreach (is_array($list) ? $list : [] as $alert) { // в ответе тревоги, внутри каждой — решения; на случай другой версии принимаем и плоский список
            foreach (is_array($alert) && isset($alert['decisions']) && is_array($alert['decisions']) ? $alert['decisions'] : [$alert] as $d) {
                $ip = is_array($d) ? (string) ($d['value'] ?? '') : '';
                if (($d['type'] ?? 'ban') !== 'ban' || !preg_match('~^[0-9a-fA-F:.]+(/\d{1,3})?$~', $ip) || isset($bans[$ip])) {
                    continue;
                }
                $bans[$ip] = ['ip' => $ip, 'why' => mb_substr((string) preg_replace('~[^A-Za-z0-9_/.:-]~', '', (string) ($d['scenario'] ?? $d['origin'] ?? '')), 0, 60),
                    'left' => mb_substr((string) preg_replace('~[^0-9a-z.]~', '', (string) ($d['duration'] ?? '')), 0, 24)];
            }
        }
    }
    return ['installed' => true, 'active' => $active, 'bouncer' => trim((string) $bn) === 'active', 'bans' => array_slice(array_values($bans), 0, 60), 'count' => count($bans)];
}

function sec_cs_unban(string $ip): void
{
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
        fail('Неверный адрес.');
    }
    if (!which(['cscli'])) {
        fail('На сервере нет программы cscli.');
    }
    $rc = run(['cscli', 'decisions', 'delete', '--ip', $ip], $out);
    if ($rc !== 0) {
        fail("CrowdSec не снял блокировку с $ip:\n" . mb_substr(trim((string) $out), -300));
    }
    echo "Блокировка с адреса $ip снята. Блокировщик уберёт его из правил файрвола в течение нескольких секунд.\n";
    exit(0);
}

function f2b_status(): array
{
    if (!which(['fail2ban-client'])) {
        return ['installed' => false, 'active' => false, 'jails' => []];
    }
    run(['systemctl', 'is-active', 'fail2ban'], $act);
    $jails = [];
    if (trim((string) $act) === 'active' && run(['fail2ban-client', 'status'], $out) === 0 && preg_match('/Jail list:\s*(.*)$/m', (string) $out, $m)) {
        foreach (array_filter(array_map('trim', explode(',', $m[1]))) as $j) {
            if (!preg_match('/^[A-Za-z0-9_\-]+$/', $j)) {
                continue;
            }
            run(['fail2ban-client', 'status', $j], $o);
            preg_match('/Currently banned:\s*(\d+)/', (string) $o, $cb);
            preg_match('/Total banned:\s*(\d+)/', (string) $o, $tb);
            preg_match('/Banned IP list:\s*(.*)$/m', (string) $o, $il);
            $jails[] = ['name' => $j, 'banned' => (int) ($cb[1] ?? 0), 'total' => (int) ($tb[1] ?? 0), 'ips' => array_slice(array_filter(preg_split('/\s+/', trim($il[1] ?? ''))), 0, 60)];
        }
    }
    return ['installed' => true, 'active' => trim((string) $act) === 'active', 'jails' => $jails];
}

/**
 * Программные зеркала дисков (mdadm) по /proc/mdstat: [[name, level, need, have, members, failed, mounts, sync]].
 * need и have — сколько дисков должно быть в массиве и сколько работает; sync — идёт ли восстановление (текст) или ''.
 */
function sys_raid(string $mdstat = '/proc/mdstat', string $mounts = '/proc/mounts'): array
{
    $where = [];
    foreach (@file($mounts, FILE_IGNORE_NEW_LINES) ?: [] as $l) {
        if (preg_match('~^/dev/(md\d+)(?:p\d+)?\s+(\S+)~', $l, $m)) {
            $where[$m[1]][] = str_replace('\\040', ' ', $m[2]);
        }
    }
    foreach (@file('/proc/swaps', FILE_IGNORE_NEW_LINES) ?: [] as $l) {
        if ($mdstat === '/proc/mdstat' && preg_match('~^/dev/(md\d+)(?:p\d+)?\s~', $l, $m)) {
            $where[$m[1]][] = 'подкачка';
        }
    }
    $res = [];
    $text = (string) @file_get_contents($mdstat, false, null, 0, 65536);
    if (!preg_match_all('/^(md\d+)\s*:\s*(\S+)\s+(?:\((?:auto-)?read-only\)\s+)?(raid\d+|linear|multipath)\s+([^\n]*)\n([^\n]*)(?:\n(\s+\[[=>.]+\][^\n]*))?/m', $text, $all, PREG_SET_ORDER)) {
        return [];
    }
    foreach ($all as $m) {
        if (!preg_match('/\[(\d+)\/(\d+)\]/', $m[5], $n)) {
            continue; // raid0 и linear: запасных дисков нет, «работает на части дисков» к ним неприменимо
        }
        preg_match_all('/(\w+)\[\d+\](\((\w)\))?/', $m[4], $d, PREG_SET_ORDER);
        $members = $failed = [];
        foreach ($d as $x) {
            if (($x[3] ?? '') === 'F') {
                $failed[] = $x[1];
            } elseif (($x[3] ?? '') !== 'S') {
                $members[] = $x[1];
            }
        }
        $res[] = ['name' => $m[1], 'level' => $m[3], 'need' => (int) $n[1], 'have' => (int) $n[2], 'members' => $members, 'failed' => $failed,
            'mounts' => array_values(array_unique($where[$m[1]] ?? [])), 'sync' => preg_match('/(recovery|resync)\s*=\s*([\d.]+%)/', (string) ($m[6] ?? ''), $y) ? $y[2] : ''];
    }
    return $res;
}

/**
 * На том ли ядре работает сервер, которое установлено в системе. image — есть ли его файл в /boot (null: в /boot ядер нет вовсе,
 * так бывает у виртуальных серверов с ядром снаружи); modules — на месте ли его модули (по выборке из modules.dep).
 */
function sys_kernel(string $root = ''): array
{
    $rel = trim((string) @file_get_contents("$root/proc/sys/kernel/osrelease"));
    $boot = [];
    foreach (glob("$root/boot/vmlinuz-*") ?: [] as $f) {
        $boot[] = substr(basename($f), 8);
    }
    usort($boot, 'version_compare');
    $dir = "$root/lib/modules/$rel";
    $mods = null; // неизвестно: модулей у ядра может не быть совсем
    $dep = @file("$dir/modules.dep", FILE_IGNORE_NEW_LINES) ?: [];
    if (count($dep) >= 20) {
        $have = $asked = 0;
        for ($i = 0, $step = max(1, intdiv(count($dep), 40)); $i < count($dep); $i += $step) {
            $asked++;
            $have += (int) file_exists($dir . '/' . strtok($dep[$i], ':'));
        }
        $mods = $have * 2 >= $asked;
    } elseif ($rel !== '' && !is_dir($dir) && is_dir("$root/lib/modules") && count(glob("$root/lib/modules/*", GLOB_ONLYDIR) ?: []) > 0) {
        $mods = false;
    }
    return ['release' => $rel, 'image' => $boot ? in_array($rel, $boot, true) : null, 'modules' => $mods, 'boot' => array_slice($boot, -4)];
}

function sec_audit(): array
{
    $uid0 = [];
    foreach (@file('/etc/passwd', FILE_IGNORE_NEW_LINES) ?: [] as $l) {
        $c = explode(':', $l);
        if (($c[2] ?? '') === '0' && $c[0] !== 'root') {
            $uid0[] = $c[0];
        }
    }
    $nopass = [];
    foreach (@file('/etc/shadow', FILE_IGNORE_NEW_LINES) ?: [] as $l) {
        $c = explode(':', $l);
        if (isset($c[1]) && $c[1] === '') {
            $nopass[] = $c[0];
        }
    }
    $auto = (string) @file_get_contents('/etc/apt/apt.conf.d/20auto-upgrades');
    $secUpd = 0;
    if (which(['apt'])) {
        $o = apt_upgradable();
        $secUpd = preg_match_all('/^\S+\/\S*security\S*\s/m', (string) $o);
    }
    $cfg = is_file(PANEL_CFG) ? (require PANEL_CFG) : [];
    return ['ssh' => sshd_conf(), 'ssh_fail' => ssh_failures(), 'fw' => fw_status(), 'plan' => fw_plan(), 'f2b' => f2b_status(), 'cs' => crowdsec_status(), 'ports' => listening_ports(),
        'apt' => which(['apt-get']) !== null && !rpm_os(),
        'autoupd' => which(['unattended-upgrade', 'unattended-upgrades']) !== null && (bool) preg_match('/Unattended-Upgrade\s+"1"/', $auto),
        'sec_updates' => (int) $secUpd, 'reboot' => is_file('/var/run/reboot-required'), 'raid' => sys_raid(), 'kernel' => sys_kernel(), 'uid0' => $uid0, 'nopass' => $nopass,
        'panel_https' => trim((string) @file_get_contents(PANEL_DOMAIN)) !== '', 'panel_2fa' => !empty($cfg['totp'])];
}

function apt_install(array $pkgs): void
{
    if (!which(['apt-get'])) {
        fail('Автоматическая установка поддерживается на Debian и Ubuntu. На этом сервере установите пакет вручную: ' . implode(' ', $pkgs));
    }
    putenv('DEBIAN_FRONTEND=noninteractive');
    if (run(array_merge(['apt-get', 'install', '-y'], $pkgs), $out) !== 0) {
        fail("Не удалось установить " . implode(', ', $pkgs) . ":\n" . trim((string) $out));
    }
}

function sec_autoupd_on(): void
{
    apt_install(['unattended-upgrades']);
    file_put_contents('/etc/apt/apt.conf.d/20auto-upgrades', "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n");
    echo "Автоматическая установка обновлений безопасности включена.\nСистема будет ставить их сама раз в сутки. Обычные обновления по-прежнему ставятся вручную.\n";
    exit(0);
}

function sec_f2b_on(): void
{
    $cs = crowdsec_status();
    if ($cs['active']) { // два механизма блокировки дублировали бы правила файрвола и мешали друг другу
        fail('На сервере уже работает CrowdSec. Ставить поверх него fail2ban панель не будет: два механизма блокировки дублируют правила файрвола и мешают друг другу.'
            . ($cs['bouncer'] ? '' : "\nНо блокировщик crowdsec-firewall-bouncer не запущен: без него CrowdSec только замечает атаки."));
    }
    apt_install(['fail2ban']);
    $ports = implode(',', sshd_conf()['ports']);
    if (!is_dir('/etc/fail2ban/jail.d')) {
        mkdir('/etc/fail2ban/jail.d', 0755, true);
    }
    file_put_contents('/etc/fail2ban/jail.d/dewiar-panel.conf', "# Dewiar Server Panel\n[sshd]\nenabled = true\nport = $ports\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\n");
    run(['systemctl', 'enable', 'fail2ban'], $o);
    if (run(['systemctl', 'restart', 'fail2ban'], $o) !== 0) {
        fail("fail2ban установлен, но не запустился:\n$o");
    }
    echo "Защита от подбора паролей включена: после 5 неудачных попыток входа по SSH за 10 минут адрес блокируется на час.\n";
    exit(0);
}

function sec_f2b_unban(string $ip): void
{
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        fail('Некорректный адрес');
    }
    $rc = run(['fail2ban-client', 'unban', $ip], $out);
    echo $rc === 0 ? "Адрес $ip разблокирован.\n" : "Не удалось разблокировать:\n$out\n";
    exit($rc === 0 ? 0 : 1);
}

function sec_fw_on(): void
{
    if (!which(['ufw'])) {
        apt_install(['ufw']);
    }
    $pre = fw_preflight(true); // до любых правил: если ufw не запускается, на сервере ничего не меняем
    if ($pre !== '') {
        fail("ФАЙРВОЛ НЕ ВКЛЮЧЁН, на сервере ничего не изменилось.\n\n$pre\n\nНажмите «Объяснить с ИИ» под этим текстом: помощник посмотрит, почему программа не запускается.");
    }
    $plan = fw_plan();
    if (!$plan['allow']) {
        fail('Не удалось определить открытые порты, файрвол не включён.');
    }
    $before = fw_probe_sites();
    echo 'До включения: сайтов проверено ' . count($before) . ', отвечают ' . count(array_filter($before, function ($c) {
        return fw_rank((int) $c) === 2;
    })) . ".\n";
    foreach ($plan['allow'] as $p) {
        run(['ufw', 'allow', $p['port'] . '/' . $p['proto']], $o);
    }
    foreach ($plan['bridges'] as $br) { // контейнеры Docker — программы этого же сервера: их связь с сервером остаётся как была
        run(['ufw', 'allow', 'in', 'on', $br], $o);
    }
    $kept = [];
    $warn = [];
    foreach ($plan['peers'] as $x) {
        if ($x['kind'] === 'lan') {
            run(['ufw', 'allow', 'from', $x['ip'], 'to', 'any', 'port', (string) $x['port'], 'proto', 'tcp'], $o);
            $kept[] = "Порт {$x['port']} ({$x['name']}) оставлен открытым для {$x['ip']}: с этого адреса вашей сети сейчас есть подключение.";
        } elseif ($x['kind'] === 'net') {
            $warn[] = "ВНИМАНИЕ: к порту {$x['port']} ({$x['name']}) сейчас подключён адрес из интернета {$x['ip']}. Новые подключения оттуда не пройдут. Если это ваша программа, откройте ей порт: «Открыть порт», поле «Только для адреса».";
        }
    }
    run(['ufw', 'default', 'deny', 'incoming'], $o);
    run(['ufw', 'default', 'allow', 'outgoing'], $o);
    // Страховка: если после включения панель окажется недоступна, файрвол сам выключится. На время проверки сайтов запас больше.
    run(['systemctl', 'stop', 'dewiar-fw-rollback.timer'], $o);
    run(['systemd-run', '--on-active=300', '--unit', 'dewiar-fw-rollback', which(['ufw']), 'disable'], $o);
    if (run(['ufw', '--force', 'enable'], $out) !== 0) {
        run(['ufw', 'disable'], $o); // включение могло оборваться на середине: возвращаем «выключен», чтобы не осталось половины правил
        run(['systemctl', 'stop', 'dewiar-fw-rollback.timer'], $o);
        fail("ФАЙРВОЛ НЕ ВКЛЮЧИЛСЯ и выключен обратно, сервер работает как до включения. Ответ программы ufw:\n" . mb_substr(trim((string) $out), 0, 600));
    }
    sleep(2);
    $after = fw_probe_sites(null, microtime(true) + 70);
    $bad = fw_worse($before, $after);
    if ($bad) { // один неудачный ответ ещё не вывод: спрашиваем эти сайты второй раз
        sleep(3);
        $bad = fw_worse($before, fw_probe_sites(array_keys($bad), microtime(true) + 40));
    }
    if ($bad) {
        run(['ufw', 'disable'], $o);
        run(['systemctl', 'stop', 'dewiar-fw-rollback.timer'], $o);
        $lines = [];
        foreach (array_slice($bad, 0, 12, true) as $d => $x) {
            $lines[] = "  $d: было {$x[0]}, стало " . ($x[1] ?: 'нет ответа');
        }
        fail("ФАЙРВОЛ ВЫКЛЮЧЕН ОБРАТНО, сервер работает как до включения.\n\nПосле включения стали отвечать хуже (" . count($bad) . "):\n" . implode("\n", $lines)
            . (count($bad) > 12 ? "\n  и ещё " . (count($bad) - 12) : '')
            . "\n\nСкорее всего, эти сайты обращаются к базе или службе не через 127.0.0.1, а по сетевому адресу. Нажмите «Объяснить с ИИ» под этим текстом: помощник посмотрит, по какому адресу эти сайты подключаются к базе.");
    }
    run(['systemctl', 'stop', 'dewiar-fw-rollback.timer'], $o);
    run(['systemd-run', '--on-active=180', '--unit', 'dewiar-fw-rollback', which(['ufw']), 'disable'], $o);
    echo "Файрвол включён. Открыты порты: " . implode(', ', array_map(function ($p) {
        return $p['port'] . '/' . $p['proto'];
    }, $plan['allow'])) . ".\n";
    if ($plan['close']) {
        echo 'Закрыты снаружи: ' . implode(', ', array_map(function ($p) {
            return $p['port'] . ' (' . $p['name'] . ')';
        }, $plan['close'])) . ".\n";
    }
    if ($plan['bridges']) {
        echo 'Программы в Docker обращаются к серверу как раньше (мосты: ' . implode(', ', $plan['bridges']) . ").\n";
    }
    echo implode("\n", array_merge($kept, $warn)) . ($kept || $warn ? "\n" : '');
    $skipped = count($before) - count(array_intersect_key($after, $before));
    echo 'После включения: ' . ($skipped > 0 ? 'проверено сайтов ' . (count($before) - $skipped) . ' из ' . count($before) . ', они отвечают' : 'все сайты (' . count($before) . ') отвечают') . " как до включения.\n";
    echo "\nВАЖНО: в течение 3 минут нажмите «Подтвердить, всё работает».\nЕсли подтверждения не будет, файрвол выключится сам. Так вы не потеряете доступ к серверу.\n";
    exit(0);
}

function sec_fw_port(string $action, string $spec): void
{
    if (!preg_match('~^(\d{1,5})/(tcp|udp)(?:@([0-9a-fA-F:.]{2,45}(?:/\d{1,3})?))?$~', $spec, $m) || (int) $m[1] < 1 || (int) $m[1] > 65535) {
        fail('Порт указывается так: 8080/tcp');
    }
    if (($m[3] ?? '') !== '') { // правило для одного адреса или сети
        if (filter_var(explode('/', $m[3])[0], FILTER_VALIDATE_IP) === false || $action === 'deny') {
            fail('Адрес указывается так: 192.168.1.46 или 192.168.1.0/24');
        }
        $rule = ['allow', 'from', $m[3], 'to', 'any', 'port', $m[1], 'proto', $m[2]];
        $rc = run(array_merge(['ufw'], $action === 'delete' ? ['--force', 'delete'] : [], $rule), $out);
        echo trim((string) $out), "\n", $rc === 0 && $action === 'allow' ? "Порт {$m[1]}/{$m[2]} открыт только для {$m[3]}.\n" : '';
        exit($rc === 0 ? 0 : 1);
    }
    $spec = $m[1] . '/' . $m[2];
    if ($action !== 'allow' && $m[2] === 'tcp') { // правила, без которых вы потеряете доступ к серверу или к самой панели, кнопкой не снимаются
        $panelPort = preg_match('/^(.*):(\d+)$/', trim((string) @file_get_contents(PANEL_LISTEN)), $pl) && strpos($pl[1], '127.') !== 0 ? (int) $pl[2] : 0;
        $byDomain = trim((string) @file_get_contents(PANEL_DOMAIN)) !== '';
        if (in_array((int) $m[1], sshd_conf()['ports'], true)) {
            fail('Это порт SSH. Закрыв его, вы потеряете доступ к серверу.');
        }
        if ((int) $m[1] === $panelPort && !$byDomain) {
            fail('Через этот порт открывается сама панель. Закрыв его, вы потеряете к ней доступ.');
        }
        if ($byDomain && in_array((int) $m[1], [80, 443], true)) {
            fail('Через этот порт открываются сайты и сама панель (она работает по доменному имени). Закрыв его, вы потеряете к ней доступ.');
        }
    }
    $rc = run($action === 'delete' ? ['ufw', '--force', 'delete', 'allow', $spec] : ['ufw', $action, $spec], $out);
    echo trim((string) $out), "\n";
    exit($rc === 0 ? 0 : 1);
}

/* ---------- Точка входа ---------- */

$cmd = $argv[1] ?? '';
switch ($cmd) {
    case 'sites':
        echo json_encode(array_values(load_sites()), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        break;
    case 'services':
        echo json_encode(list_services());
        break;
    case 'service-restart':
        service_restart((string) ($argv[2] ?? ''));
        break;
    case 'service-stop':
        service_power((string) ($argv[2] ?? ''), 'stop');
        break;
    case 'service-start':
        service_power((string) ($argv[2] ?? ''), 'start');
        break;
    case 'ssl-issue':
        ssl_issue((string) ($argv[2] ?? ''), ($argv[3] ?? '') === 'force');
        break;
    case 'ssl-dns-start':
        ssl_dns_start((string) ($argv[2] ?? ''));
        break;
    case 'ssl-dns-finish':
        ssl_dns_finish((string) ($argv[2] ?? ''));
        break;
    case 'site-options':
        $o = site_options();
        unset($o['domains']);
        if (($argv[2] ?? '') !== '' && ($sm = site_meta(strtolower((string) $argv[2])))) { // на какой службе PHP сайт сейчас
            $o['php_current'] = site_php_inst($sm)['unit'] ?? '';
        }
        echo json_encode($o, JSON_UNESCAPED_SLASHES);
        break;
    case 'site-create':
        site_create();
        break;
    case 'nginx-upgrade': // запуск в фоне: отчёт пишется в файл и переживает перезапуск nginx, через который может открываться сама панель
        nginx_upgrade_start();
        break;
    case 'nginx-upgrade-run':
        nginx_upgrade();
        break;
    case 'nginx-upgrade-result':
        echo json_encode(nginx_upgrade_result(), JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        break;
    case 'php-move':
        php_move((string) ($argv[2] ?? ''), (string) ($argv[3] ?? ''));
        break;
    case 'site-php':
        site_php((string) ($argv[2] ?? ''), (string) ($argv[3] ?? ''));
        break;
    case 'site-delete':
        site_delete((string) ($argv[2] ?? ''));
        break;
    case 'iso':
        echo json_encode(iso_report(), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        break;
    case 'site-isolate':
        site_isolate((string) ($argv[2] ?? ''));
        break;
    case 'site-log-on':
        site_log_on((string) ($argv[2] ?? ''));
        break;
    case 'site-restore':
        site_restore((string) ($argv[2] ?? ''));
        break;
    case 'site-purge':
        site_purge((string) ($argv[2] ?? ''));
        break;
    case 'sites-removed':
        echo json_encode(sites_removed(), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        break;
    case 'site-remove-check': // можно ли убрать сайт кнопкой и что уйдёт вместе с ним: для текста подтверждения
        $sites = load_sites(false);
        $d = strtolower((string) ($argv[2] ?? ''));
        echo json_encode(['blocker' => site_remove_blocker($sites, $d), 'with' => isset($sites[$d]) ? site_file_mates($sites, $d) : []], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        break;
    case 'config-save':
        config_save((string) ($argv[2] ?? ''), (string) ($argv[3] ?? ''));
        break;
    case 'security':
        echo json_encode(security_report(), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        break;
    case 'sec-refresh':
        sec_refresh();
        break;
    case 'sec-upgrade': // запуск в фоне: вместе с пакетами перезапускается nginx, через который может открываться панель
        sec_upgrade_start();
        break;
    case 'sec-upgrade-run':
        sec_upgrade();
        break;
    case 'web-heal':
        echo json_encode(web_heal_state(), JSON_UNESCAPED_UNICODE);
        break;
    case 'web-heal-on':
        web_heal_set(true);
        break;
    case 'web-heal-off':
        web_heal_set(false);
        break;
    case 'sec-upgrade-result':
        echo json_encode(bg_job_result('sec-upgrade'), JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        break;
    case 'sec-http2-off':
        sec_http2_off();
        break;
    case 'sec-apache-http2-off':
        sec_apache_http2_off();
        break;
    case 'backup-config':
        backup_config_save();
        break;
    case 'backup-run':
        backup_run();
        break;
    case 'backup-start':
        run(['systemctl', 'start', '--no-block', 'dewiar-backup.service'], $o);
        echo "Создание копии запущено в фоне. Обновите страницу через несколько минут.\n", $o;
        break;
    case 'backups':
        echo json_encode(backups_list(), JSON_UNESCAPED_UNICODE);
        break;
    case 'backup-site':
        backup_site(strtolower((string) ($argv[2] ?? '')));
        break;
    case 'site-log':
        site_log(strtolower((string) ($argv[2] ?? '')), (string) ($argv[3] ?? 'access'), ($argv[4] ?? '') === 'strict');
        break;
    case 'backup-read':
        readfile(backup_path((string) ($argv[2] ?? ''), (string) ($argv[3] ?? '')));
        break;
    case 'backup-all': // вся копия одним архивом: файлы уже сжаты, поэтому tar без сжатия, потоком и без временного файла
        $id = (string) ($argv[2] ?? '');
        if (!preg_match(SET_RE, $id) || !is_dir(AUTO_DIR . "/$id")) {
            fail('Копия не найдена');
        }
        $names = array_values(array_filter(scandir(AUTO_DIR . "/$id") ?: [], function ($n) use ($id) {
            return preg_match(BFILE_RE, $n) && is_file(AUTO_DIR . "/$id/$n");
        }));
        if (($argv[3] ?? '') === 'size') { // точный размер будущего архива: заголовок 512 байт на файл, содержимое кратно 512, в конце два пустых блока
            $n = 1024;
            foreach ($names as $f) {
                $n += 512 + (int) (ceil(filesize(AUTO_DIR . "/$id/$f") / 512) * 512);
            }
            echo $names ? $n : 0;
            break;
        }
        if ($names) {
            passthru('tar -cf - -b 1 --format=gnu --owner=0 --group=0 -C ' . escapeshellarg(AUTO_DIR . "/$id") . ' -- ' . implode(' ', array_map('escapeshellarg', $names)));
        }
        break;
    case 'backup-delete':
        if (!preg_match(SET_RE, (string) ($argv[2] ?? '')) || !is_dir(AUTO_DIR . '/' . $argv[2])) {
            fail('Копия не найдена');
        }
        run(['rm', '-rf', AUTO_DIR . '/' . $argv[2]], $o);
        echo "Копия удалена.\n";
        break;
    case 'db-restore':
        db_restore((string) ($argv[2] ?? ''));
        break;
    case 'cron-user-off':
        cron_personal_set((string) ($argv[2] ?? ''), false);
        break;
    case 'cron-user-on':
        cron_personal_set((string) ($argv[2] ?? ''), true);
        break;
    case 'cron-list':
        echo json_encode(cron_list(), JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        break;
    case 'cron-add':
        cron_add();
        break;
    case 'cron-delete':
        cron_delete((string) ($argv[2] ?? ''));
        break;
    case 'ftp-info':
        echo json_encode(pftp_info(), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        break;
    case 'ftp-add':
        pftp_add();
        break;
    case 'ftp-passwd':
        pftp_passwd();
        break;
    case 'ftp-delete':
        pftp_delete((string) ($argv[2] ?? ''));
        break;
    case 'mail-info':
        echo json_encode(mail_info(), JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        break;
    case 'mail-flush':
        mail_flush();
        break;
    case 'mail-show':
        mail_show((string) ($argv[2] ?? ''));
        break;
    case 'mail-clear-rcpt':
        mail_clear_rcpt((string) ($argv[2] ?? ''));
        break;
    case 'mail-clear-frozen':
        mail_clear_frozen();
        break;
    case 'panel-update-check':
        $cur = trim((string) @file_get_contents('/opt/dewiar-panel/VERSION'));
        run(['curl', '-fsSL', '-m', '8', 'https://raw.githubusercontent.com/dwr-git/dewiar-server-panel/main/VERSION?t=' . time()], $o);
        $latest = trim((string) $o);
        echo json_encode(['current' => $cur, 'latest' => preg_match('/^\d+\.\d+\.\d+$/', $latest) ? $latest : null]);
        break;
    case 'panel-update':
        if (!is_executable('/usr/local/sbin/dewiar-panel')) {
            fail('Команда dewiar-panel не найдена. Обновите панель вручную по инструкции.');
        }
        $rc = run(['systemd-run', '--no-block', '--collect', '--unit', 'dewiar-panel-update-' . time(), '/usr/local/sbin/dewiar-panel', 'update'], $o);
        if ($rc !== 0) { // старый systemd (CentOS 7, Debian 9) не знает --collect: из-за этого кнопка обновления там не работала
            $rc = run(['systemd-run', '--no-block', '--unit', 'dewiar-panel-update-' . time() . 'b', '/usr/local/sbin/dewiar-panel', 'update'], $o);
        }
        echo $rc === 0 ? "Обновление запущено. Панель перезапустится сама, обновите страницу через минуту.\n" : "Не удалось запустить обновление:\n$o\n";
        exit($rc === 0 ? 0 : 1);
    case 'analytics':
        echo json_encode(analytics((string) ($argv[2] ?? '*'), (int) ($argv[3] ?? 24)), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        break;
    case 'alerts-get':
        $c = alerts_cfg();
        $st = json_decode((string) @file_get_contents(ALERT_STATE), true) ?: [];
        $boxes = [];
        if (which(['doveadm']) && run(['doveadm', 'user', '*'], $bo) === 0) {
            $boxes = array_slice(array_values(array_filter(array_map('trim', explode("\n", (string) $bo)), function ($l) {
                return (bool) preg_match('/^[^\s@]+@[^\s@]+$/', $l);
            })), 0, 300);
        }
        echo json_encode(['enabled' => $c['enabled'], 'has_token' => $c['token'] !== '', 'api' => (string) ($c['api'] ?? ''), 'recover' => recover_on($c), 'recover_block' => recover_block($c), 'chat_id' => $c['chat_id'], 'bot' => (string) ($c['bot'] ?? ''), 'chat_name' => (string) ($c['chat_name'] ?? ''), 'rules' => $c['rules'],
            'mailboxes' => $c['mailboxes'], 'all_mailboxes' => $boxes,
            'last' => $st['last'] ?? 0, 'last_error' => $st['last_error'] ?? '', 'active' => array_column($st['keys'] ?? [], 'text')], JSON_UNESCAPED_UNICODE);
        break;
    case 'alerts-save':
        alerts_save();
        break;
    case 'alerts-find-chat':
        alerts_find_chat();
        break;
    case 'alerts-connect':
        alerts_connect();
        break;
    case 'alerts-api':
        alerts_api();
        break;
    case 'alerts-recover':
        alerts_recover();
        break;
    case 'recover-state': // до входа в панель: показывать ли на странице «Забыли пароль?» кнопку с кодом
        echo recover_on(alerts_cfg()) ? "on\n" : "off\n";
        break;
    case 'recover-send':
        recover_send((string) ($argv[2] ?? ''));
        break;
    case 'recover-apply':
        recover_apply();
        break;
    case 'alerts-disconnect':
        alerts_disconnect();
        break;
    case 'alerts-test':
        [$ok, $res] = alerts_send('🖥 ' . gethostname() . "\n✅ Проверочное сообщение от Dewiar Server Panel. Оповещения настроены верно.");
        echo $ok ? "Сообщение отправлено. Проверьте Telegram.\n" : 'Не удалось отправить: ' . (is_string($res) ? $res : 'ошибка') . "\n";
        exit($ok ? 0 : 1);
    case 'alerts-run':
        site_tmp_gc(); // раз в сутки: старые файлы из своих временных папок сайтов
        screen_blocks_expire(); // блокировки с «Экрана» временные: истёкшие снимаются, даже если экран никто не открывал
        web_heal_run(); // веб-сервер лежит после сбоя: поднимаем до проверки сайтов, если это включено
        sitecheck_run(); // доступность сайтов проверяется всегда, даже если оповещения выключены
        own_run(); // свои проверки: адреса и порты с ожидаемым ответом
        nodes_poll(); // «Мои серверы»: состояние других панелей
        traps_tick(); // ловушки: новые срабатывания
        traps_auto(); // ловушки: поставить на сайты панели, если включены
        guard_spawn(); // страж: если включён, его цикл проверок перезапускается каждые пять минут
        snapauto_tick(); // слепок по расписанию: запускается в фоне, если настал назначенный час
        digest_tick(); // раз в сутки: замер диска для прогноза и, если включена, утренняя сводка
        site_shots_schedule(); // снимки сайтов для карточек: раз в сутки, отдельной задачей
        dbtool_check(); // раз в сутки: не вышла ли новая версия Adminer
        widget_schedule(); // раз в неделю обновляется индекс сайтов с включённым ИИ-виджетом
        alerts_run();
        break;
    case 'panel-info':
        echo json_encode(['domain' => trim((string) @file_get_contents(PANEL_DOMAIN)), 'listen' => trim((string) @file_get_contents(PANEL_LISTEN)),
            'https' => trim((string) @file_get_contents(PANEL_HTTPS)), 'fingerprint' => is_file(PANEL_HTTPS) ? panel_https_fingerprint() : '']);
        break;
    case 'panel-https-on':
        panel_https_on();
        break;
    case 'panel-https-off':
        panel_https_off();
        break;
    case 'ssl-dns-check':
        echo json_encode(ssl_dns_check((string) ($argv[2] ?? '')), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        break;
    case 'panel-domain-check':
        echo json_encode(panel_domain_check((string) ($argv[2] ?? '')), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        break;
    case 'panel-domain-set':
        panel_domain_set((string) ($argv[2] ?? ''));
        break;
    case 'panel-domain-off':
        panel_domain_off();
        break;
    case 'totp-set':
        $secret = trim((string) stream_get_contents(STDIN));
        if (!preg_match('/^[A-Z2-7]{32}$/', $secret)) {
            fail('Некорректный ключ двухфакторного входа');
        }
        panel_cfg_update(function ($c) use ($secret) {
            $c['totp'] = $secret;
            return $c;
        });
        echo "Двухфакторный вход включён. Теперь при входе нужен код из приложения.\n";
        break;
    case 'totp-off':
        panel_cfg_update(function ($c) {
            unset($c['totp']);
            return $c;
        });
        echo "Двухфакторный вход выключен.\n";
        break;
    case 'sec-audit':
        echo json_encode(sec_audit(), JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        break;
    case 'sec-autoupd-on':
        sec_autoupd_on();
        break;
    case 'sec-f2b-on':
        sec_f2b_on();
        break;
    case 'sec-cs-unban':
        sec_cs_unban((string) ($argv[2] ?? ''));
        break;
    case 'sec-f2b-unban':
        sec_f2b_unban((string) ($argv[2] ?? ''));
        break;
    case 'sec-fw-on':
        sec_fw_on();
        break;
    case 'sec-fw-confirm':
        run(['systemctl', 'stop', 'dewiar-fw-rollback.timer'], $o);
        echo "Подтверждено. Файрвол остаётся включённым.\n";
        break;
    case 'sec-fw-off':
        run(['systemctl', 'stop', 'dewiar-fw-rollback.timer'], $o);
        $rc = run(['ufw', 'disable'], $o);
        echo $rc === 0 ? "Файрвол выключен. Правила сохранены и вернутся при включении.\n" : $o;
        exit($rc === 0 ? 0 : 1);
    case 'sec-fw-allow':
        sec_fw_port('allow', (string) ($argv[2] ?? ''));
        break;
    case 'sec-fw-deny':
        sec_fw_port('deny', (string) ($argv[2] ?? ''));
        break;
    case 'sec-fw-delete':
        sec_fw_port('delete', (string) ($argv[2] ?? ''));
        break;
    case 'mail-autoclean-on':
        mail_autoclean(true);
        break;
    case 'mail-autoclean-off':
        mail_autoclean(false);
        break;
    case 'service-reload':
        service_reload((string) ($argv[2] ?? ''));
        break;
    case 'reboot':
        echo "Сервер уходит на перезагрузку. Панель будет недоступна 1–3 минуты.\n";
        run(['systemctl', 'reboot'], $out);
        echo $out;
        break;
    case 'databases':
        echo json_encode(list_databases());
        break;
    case 'db-dump':
        db_dump((string) ($argv[2] ?? ''));
        break;
    case 'dumps':
        echo json_encode(list_dumps());
        break;
    case 'dump-read':
        readfile(dump_path((string) ($argv[2] ?? '')));
        break;
    case 'dump-delete':
        unlink(dump_path((string) ($argv[2] ?? '')));
        echo "Дамп удалён.\n";
        break;
    case 'site-config':
        echo json_encode(site_config((string) ($argv[2] ?? '')), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        break;
    default:
        if (!ext_dispatch($cmd, $argv) && !ai_dispatch($cmd) && !widget_dispatch($cmd, $argv) && !tools_dispatch($cmd, $argv) && !screen_dispatch($cmd, $argv) && !snap_dispatch($cmd, $argv) && !checks_dispatch($cmd, $argv) && !nodes_dispatch($cmd, $argv) && !incidents_dispatch($cmd, $argv) && !digest_dispatch($cmd, $argv) && !adopt_dispatch($cmd, $argv) && !snapauto_dispatch($cmd, $argv) && !sandbox_dispatch($cmd, $argv) && !guard_dispatch($cmd, $argv) && !rules_dispatch($cmd, $argv) && !traps_dispatch($cmd, $argv)) {
            fail('Неизвестная команда');
        }
}
