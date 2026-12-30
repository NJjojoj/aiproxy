# ---------------------------------------------------------------- 入口

def main(argv):
    if not argv or argv[0] in ('-h', '--help', 'help'):
        print(__doc__)
        return 0
    cmd, args = argv[0], argv[1:]
    try:
        if cmd == 'setup':
            return 0 if cmd_setup() else 1
        if cmd == 'core-update':
            return 0 if ensure_core(update=True) else 1
        if cmd == 'sub':
            if not args:
                cmd_sub_list(); return 0
            if args[0] == 'add':
                if len(args) < 2:
                    print('用法：sub add <url|本地路径> [名字]'); return 2
                return 0 if cmd_sub_add(args[1], args[2] if len(args) > 2 else None) else 1
            if args[0] == 'update':
                return 0 if cmd_sub_update(args[1:] or None) else 1
            if args[0] == 'rm':
                if len(args) < 2:
                    print('用法：sub rm <名字>'); return 2
                cmd_sub_rm(args[1]); return 0
            if args[0] == 'list':
                cmd_sub_list(); return 0
            print('未知子命令'); return 2
        if cmd == 'start':
            return 0 if cmd_start(pick=True) else 1
        if cmd == 'start-fast':
            return 0 if cmd_start(pick=False) else 1
        if cmd == 'stop':
            return 0 if cmd_stop() else 1
        if cmd == 'restart':
            return 0 if cmd_restart() else 1
        if cmd == 'reload':
            return 0 if cmd_reload() else 1
        if cmd == 'status':
            return 0 if cmd_status() else 1
        if cmd == 'test':
            top = int(args[0]) if args and args[0].isdigit() else 6
            if '--global' in args:
                return 0 if (is_running() and pick_global() is not None) else 1
            return 0 if cmd_test(top) else 1
        if cmd == 'nodes':
            return 0 if cmd_nodes('--alive' in args) else 1
        if cmd == 'select':
            if not args:
                print('用法：select <节点名> [--global]'); return 2
            g = GROUP_G if '--global' in args else GROUP
            return 0 if cmd_select(' '.join(a for a in args if a != '--global'), g) else 1
        if cmd == 'update':
            return 0 if cmd_update(apply='--apply' in args) else 1
        if cmd == 'pack':
            return 0 if cmd_pack() else 1
        if cmd == 'release':
            return 0 if cmd_release(push='--no-push' not in args) else 1
        if cmd == 'restart-console':
            restart_console(); return 0
        if cmd == 'env':
            return 0 if cmd_env() else 1
        if cmd == 'check':
            return 0 if cmd_check(quick='--full' not in args) else 1
        if cmd == 'sysproxy':
            return 0 if cmd_sysproxy(args[0] if args else 'status') else 1
        if cmd == 'custom':
            if not args or args[0] == 'list':
                cl = load_custom_nodes()
                if not cl:
                    print('没有自建节点。添加：custom add <分享链接> [名称]')
                for i, n in enumerate(cl):
                    print('[%d] %s  %s://%s:%s' % (i, n['name'], n.get('type', '?'), n.get('server', '?'), n.get('port', '?')))
                return 0
            if args[0] == 'add':
                if len(args) < 2:
                    print('用法：custom add <分享链接（支持多行/空格分隔，ss/vmess/vless/trojan/hy2）> [名称]')
                    return 2
                n = cmd_custom_add(args[1], args[2] if len(args) > 2 else None)
                print('已添加 %d 个自建节点。' % n if n else '没有解析出任何节点（检查链接格式）。')
                if n and is_running():
                    cmd_reload()
                return 0 if n else 1
            if args[0] == 'rm':
                if len(args) < 2 or not args[1].isdigit():
                    print('用法：custom rm <序号（见 custom list）>')
                    return 2
                ok = cmd_custom_rm(int(args[1]))
                print('已删除。' if ok else '序号不存在。')
                if ok and is_running():
                    cmd_reload()
                return 0 if ok else 1
            print('用法：custom list | add <链接> [名称] | rm <序号>')
            return 2
        if cmd == 'log':
            print(tail_log(int(args[0]) if args and args[0].isdigit() else 40)); return 0
        if cmd == 'gui':
            return 0 if cmd_gui(open_browser='--no-browser' not in args, serve_only='--serve-only' in args,
                                elevated='--elevated' in args, tun_on='--tun-on' in args) else 1
        if cmd == 'gen':
            conf = build_core_config(); validate_config(); print('配置已生成：%s（%d 条规则）' % (CORE_CFG, len(conf['rules']))); return 0
        if cmd == 'pac':
            print(pac_text()); return 0
        print('未知命令，看 help'); return 2
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
