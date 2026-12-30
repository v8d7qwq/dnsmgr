<?php

// Run with: php -n tests/mcp-dmtask.php
namespace think\facade {
    class Db
    {
        public static function name($table)
        {
            return \app\lib\NewDb::$store->name($table);
        }
    }
}

namespace {
    use app\lib\NewDb;
    use app\lib\mcp\ToolRegistry;

    require __DIR__ . '/support/monitor.php';
    require __DIR__ . '/../app/lib/mcp/MonitorKey.php';
    require __DIR__ . '/../app/lib/mcp/ToolRegistry.php';

    function request()
    {
        static $request;
        return $request ??= (object)['user' => ['type' => 'user', 'level' => 2]];
    }

    function expect($condition, $message): void
    {
        if (!$condition) throw new RuntimeException($message);
        echo "PASS $message\n";
    }

    NewDb::$store = new tests\Store();
    NewDb::$store->tables['dmtask'] = [[
        'id' => 7, 'did' => 1, 'rr' => 'www', 'recordid' => 'record-1', 'type' => 2,
        'main_value' => '192.0.2.1', 'backup_value' => 'backup.example.test',
        'checktype' => 1, 'checkurl' => '198.51.100.2', 'tcpport' => 443,
        'frequency' => 5, 'cycle' => 3, 'timeout' => 2, 'proxy' => 0, 'tcp_proxy_id' => 9,
        'cdn' => 0, 'cname_flatten' => 1, 'remark' => '', 'recordinfo' => '{"TTL":600}',
    ]];

    $tasks = array_column(require __DIR__ . '/../app/lib/mcp/tools/task.php', null, 'name');
    $prefill = $tasks['dmonitor_manage']['actions']['edit']['before'];
    $edit = $prefill(['id' => 7, 'remark' => 'updated']);
    expect(($edit['tcp_proxy_id'] ?? null) === 9 && ($edit['cname_flatten'] ?? null) === 1,
        'Editing only a remark preserves the TCP proxy and CNAME flattening');
    $edit = $prefill(['id' => 7, 'tcp_proxy_id' => 0, 'cname_flatten' => false]);
    expect($edit['tcp_proxy_id'] === 0 && $edit['cname_flatten'] === false,
        'Explicitly disabling the proxy and flattening is respected');

    $registry = new ToolRegistry();
    $tools = array_column($registry->listTools(), 'inputSchema', 'name');
    $fields = $tools['dmonitor_manage']['properties'];
    expect($fields['tcp_proxy_id']['type'] === 'integer' && $fields['cname_flatten']['type'] === 'boolean',
        'MCP advertises the local monitoring settings');
    expect($tools['record_manage']['properties']['dm_target']['enum'] === ['main', 'backup'],
        'Record edits can explicitly target the main or backup value');
    request()->user['level'] = 1;
    expect(!in_array('dmonitor_manage', array_column($registry->listTools(), 'name'), true),
        'Monitoring management remains admin-only');
}
