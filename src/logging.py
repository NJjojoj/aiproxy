def _rotate_log(path, max_bytes=None, backups=None):
    """按大小轮转单个日志：path -> path.1 -> ... -> path.<backups>，超出份数的旧文件删除。
    未达阈值/文件不存在返回 False，发生轮转返回 True；任何 I/O 错误都吞掉，绝不抛异常。"""
    max_bytes = LOG_MAX_BYTES if max_bytes is None else max_bytes
    backups = LOG_BACKUPS if backups is None else backups
    try:
        if not os.path.exists(path) or os.path.getsize(path) < max_bytes:
            return False
        backups = max(0, int(backups))
        if backups == 0:
            os.remove(path)
            return True
        oldest = '%s.%d' % (path, backups)
        if os.path.exists(oldest):
            os.remove(oldest)
        for i in range(backups - 1, 0, -1):
            src = '%s.%d' % (path, i)
            if os.path.exists(src):
                os.replace(src, '%s.%d' % (path, i + 1))
        os.replace(path, path + '.1')
        return True
    except Exception:
        return False


def rotate_logs_dir(logs_dir=None, max_bytes=None, backups=None, skip=()):
    """把 logs/ 下所有达到阈值的日志（含 error.log、mihomo.log、gui.*.log、subupd.log 等）轮转。
    跳过已经是轮转备份的文件（*.1/*.2/...）与 skip 中的活动日志。返回实际轮转的文件名列表。"""
    d = logs_dir or LOGS
    max_bytes = LOG_MAX_BYTES if max_bytes is None else max_bytes
    backups = LOG_BACKUPS if backups is None else backups
    rotated = []
    skip = set(skip or ())
    try:
        names = sorted(os.listdir(d))
    except Exception:
        return rotated
    with _LOG_IO_LOCK:
        for name in names:
            if name in skip or re.search(r'\.\d+$', name):
                continue
            p = os.path.join(d, name)
            try:
                if not os.path.isfile(p):
                    continue
            except Exception:
                continue
            if _rotate_log(p, max_bytes, backups):
                rotated.append(name)
    return rotated


def log_error(func, exc=None, msg=''):
    """把异常/失败路径写入 logs/error.log：时间 + 函数名 + 消息 + 异常堆栈，并按大小轮转。
    写日志本身绝不能影响业务流程：任何错误都吞掉。"""
    try:
        os.makedirs(LOGS, exist_ok=True)
        now = time.strftime('%Y-%m-%d %H:%M:%S')
        text_msg = str(msg or '')
        if exc is not None and not text_msg:
            text_msg = str(exc)
        if not text_msg:
            text_msg = 'error'
        parts = ['===== %s [%s] %s' % (now, func, text_msg)]
        if exc is not None:
            if isinstance(exc, BaseException):
                tb = ''.join(__import__('traceback').format_exception(type(exc), exc, exc.__traceback__)).rstrip()
            else:
                tb = str(exc).rstrip()
            if tb:
                parts.append(tb)
        elif sys.exc_info()[0] is not None:
            tb = __import__('traceback').format_exc().rstrip()
            if tb:
                parts.append(tb)
        payload = '\n'.join(parts) + '\n'
        with _LOG_IO_LOCK:
            _rotate_log(ERROR_LOG_PATH, ERROR_LOG_MAX_BYTES, ERROR_LOG_BACKUPS)
            with open(ERROR_LOG_PATH, 'a', encoding='utf-8') as f:
                f.write(payload)
    except Exception:
        pass


def log_errors(fn):
    """装饰器：关键入口的未捕获异常写入 error.log 后继续抛出，不改变原行为。"""
    @functools.wraps(fn)
    def _wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as e:
            log_error(fn.__name__, e, '未捕获异常')
            raise
    return _wrapped


