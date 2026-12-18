<?php
// Persona stubs for the phpox sandbox (#4629), prepended to every evaluation.
// server.php disables the real functions (PHP 8 then lets user code define
// them), so a payload that runs a command or asks about the host gets what
// the Meridian customer portal (personas/personas.json: customer-portal-02,
// nginx 1.22.1 on Debian 12) would plausibly answer, and nothing is executed.
// Unknown commands answer nothing, like a command that printed nothing.

function __phpox_cmd(string $cmd): string
{
    $c = trim(preg_replace('/\s+/', ' ', $cmd) ?? '');
    $c = preg_replace('/\s*2>&1$/', '', $c) ?? $c;
    $canned = [
        'id' => "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n",
        'whoami' => "www-data\n",
        'pwd' => "/var/www/html\n",
        'hostname' => "customer-portal-02\n",
        'uname' => "Linux\n",
        'uname -a' => "Linux customer-portal-02 6.1.0-28-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22) x86_64 GNU/Linux\n",
        'uname -r' => "6.1.0-28-amd64\n",
        'uname -m' => "x86_64\n",
        'ls' => "assets\nindex.php\nlogin.php\norders.php\nupload\n",
        'cat /etc/hostname' => "customer-portal-02\n",
        'cat /etc/issue' => "Debian GNU/Linux 12 \\n \\l\n\n",
        'cat /etc/passwd' => "root:x:0:0:root:/root:/bin/bash\n"
            . "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            . "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            . "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            . "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            . "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
            . "deploy:x:1000:1000:Meridian deploy,,,:/home/deploy:/bin/bash\n",
    ];
    if (isset($canned[$c])) {
        return $canned[$c];
    }
    if (preg_match('/^echo (.*)$/s', $c, $m)) {
        return trim($m[1], "\"'") . "\n";
    }
    return '';
}

function system(string $command, &$result_code = null): string|false
{
    $out = __phpox_cmd($command);
    echo $out;
    $result_code = 0;
    $lines = explode("\n", rtrim($out, "\n"));
    return (string) end($lines);
}

function exec(string $command, &$output = null, &$result_code = null): string|false
{
    $out = rtrim(__phpox_cmd($command), "\n");
    $lines = $out === '' ? [] : explode("\n", $out);
    $output = array_merge(is_array($output) ? $output : [], $lines);
    $result_code = 0;
    return $lines ? (string) end($lines) : '';
}

function shell_exec(string $command): string|false|null
{
    $out = __phpox_cmd($command);
    return $out === '' ? null : $out;
}

function passthru(string $command, &$result_code = null)
{
    echo __phpox_cmd($command);
    $result_code = 0;
    return null;
}

function php_uname(string $mode = 'a'): string
{
    $parts = [
        's' => 'Linux',
        'n' => 'customer-portal-02',
        'r' => '6.1.0-28-amd64',
        'v' => '#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)',
        'm' => 'x86_64',
    ];
    return $parts[$mode] ?? implode(' ', $parts);
}

function gethostname(): string|false
{
    return 'customer-portal-02';
}

function get_current_user(): string
{
    return 'www-data';
}

function getmyuid(): int|false
{
    return 33;
}

function getmygid(): int|false
{
    return 33;
}

function phpinfo(int $flags = INFO_ALL): bool
{
    echo "phpinfo()\nPHP Version => 8.2.26\n\n"
        . "System => " . php_uname() . "\n"
        . "Server API => FPM/FastCGI\n"
        . "Loaded Configuration File => /etc/php/8.2/fpm/php.ini\n"
        . "disable_functions => no value\n"
        . "open_basedir => no value\n";
    return true;
}
