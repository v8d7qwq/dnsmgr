<?php

use app\lib\mcp\ToolRegistry as T;
use think\facade\Db;

return [
    [
        'name' => 'monitor_feed',
        'title' => '读取断线和改名记录',
        'description' => '按编号增量读取容灾监控的断线、恢复记录，以及被监控域名的改名、换IP记录。只读，供外部监控系统定时调用。',
        'readOnly' => true,
        'properties' => [
            'event' => T::int('只返回编号大于它的断线和恢复记录，默认0'),
            'change' => T::int('只返回编号大于它的改名、换IP记录，默认0'),
        ],
        'actions' => [
            'read' => [
                'desc' => '读取监控任务现状和两类新记录，每类最多5000条',
                // 只读监控密钥只能调用带这个标记的动作
                'monitor' => true,
                'handler' => function ($args) {
                    $time = fn($date) => (int)strtotime((string)$date);
                    $names = Db::name('domain')->column('name', 'id');
                    $tasks = $watched = [];
                    foreach (Db::name('dmtask')->order('id')->select() as $row) {
                        $domain = $names[$row['did']] ?? null;
                        if ($domain === null) continue;
                        $watched[$domain] = $domain;
                        $tasks[] = [
                            'id' => (int)$row['id'],
                            'host' => $row['rr'] === '@' ? $domain : $row['rr'] . '.' . $domain,
                            'value' => (string)$row['main_value'],
                            'active' => (int)$row['active'],
                            'status' => (int)$row['status'],
                            'checked' => (int)$row['checktime'],
                        ];
                    }
                    $events = [];
                    foreach (Db::name('dmlog')->where('id', '>', max(0, intval($args['event'] ?? 0)))->whereIn('action', [1, 2])->order('id')->limit(5000)->select() as $row) {
                        $events[] = ['id' => (int)$row['id'], 'task' => (int)$row['taskid'], 'kind' => (int)$row['action'], 'at' => $time($row['date'])];
                    }
                    // 只给有监控的域名，且只给主机记录和 IP 的改动。TXT 等记录的内容可能是验证口令，不外传。
                    $changes = $kinds = [];
                    foreach (['A', 'AAAA', 'CNAME'] as $from) {
                        foreach (['A', 'AAAA', 'CNAME'] as $to) $kinds[] = "% [$from] % → % [$to] %";
                    }
                    $rows = empty($watched) ? [] : Db::name('log')->where('id', '>', max(0, intval($args['change'] ?? 0)))->where('action', '修改解析')
                        ->whereIn('domain', array_values($watched))->where('data', 'like', $kinds, 'OR')->order('id')->limit(5000)->select();
                    foreach ($rows as $row) {
                        $changes[] = ['id' => (int)$row['id'], 'at' => $time($row['addtime']), 'domain' => $row['domain'], 'data' => (string)$row['data']];
                    }
                    return ['ok' => true, 'now' => time(), 'tasks' => $tasks, 'events' => $events, 'changes' => $changes];
                },
            ],
        ],
    ],
];
