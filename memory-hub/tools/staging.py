"""Local append-only turn journal. No model calls, no durable-memory promotion."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
from datetime import datetime, timezone
from store_lock import locked

ROOT = Path(r'D:\Workspace\Memory')


class LockedConnection(sqlite3.Connection):
    def close(self):
        try:
            super().close()
        finally:
            lock = getattr(self, '_writer_lock', None)
            if lock:
                self._writer_lock = None
                lock.__exit__(None, None, None)


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def connect(root):
    root.mkdir(parents=True, exist_ok=True)
    lock = locked(root)
    lock.__enter__()
    try:
        db = sqlite3.connect(root / 'staging.sqlite3', timeout=2, factory=LockedConnection)
    except Exception:
        lock.__exit__(*sys.exc_info())
        raise
    db._writer_lock = lock
    try:
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA synchronous=FULL')
        db.executescript('''
        CREATE TABLE IF NOT EXISTS journal(seq INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL,
          session TEXT NOT NULL, turn TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL,
          created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS receipts(key TEXT PRIMARY KEY, payload TEXT NOT NULL);
        CREATE TRIGGER IF NOT EXISTS journal_no_update BEFORE UPDATE ON journal
          BEGIN SELECT RAISE(ABORT,'append only'); END;
        CREATE TRIGGER IF NOT EXISTS journal_no_delete BEFORE DELETE ON journal
          BEGIN SELECT RAISE(ABORT,'append only'); END;
        CREATE TRIGGER IF NOT EXISTS receipt_no_update BEFORE UPDATE ON receipts
          BEGIN SELECT RAISE(ABORT,'append only'); END;
        CREATE TRIGGER IF NOT EXISTS receipt_no_delete BEFORE DELETE ON receipts
          BEGIN SELECT RAISE(ABORT,'append only'); END;
        CREATE TRIGGER IF NOT EXISTS journal_no_replace BEFORE INSERT ON journal
          WHEN EXISTS(SELECT 1 FROM journal WHERE key=NEW.key OR seq=NEW.seq)
          BEGIN SELECT RAISE(IGNORE); END;
        CREATE TRIGGER IF NOT EXISTS receipt_no_replace BEFORE INSERT ON receipts
          WHEN EXISTS(SELECT 1 FROM receipts WHERE key=NEW.key)
          BEGIN SELECT RAISE(IGNORE); END;
        CREATE INDEX IF NOT EXISTS session_seq ON journal(session,seq);
        CREATE TABLE IF NOT EXISTS ingest_cursors(session TEXT PRIMARY KEY,path TEXT NOT NULL,offset INTEGER NOT NULL,hash TEXT NOT NULL,turn TEXT NOT NULL);
        ''')
        return db
    except BaseException:
        db.close()
        raise


def add(db, session, turn, kind, data):
    payload = encode(data)
    key = hashlib.sha256(encode([session, turn, kind, data]).encode()).hexdigest()
    db.execute('INSERT OR IGNORE INTO journal(key,session,turn,kind,payload,created) VALUES(?,?,?,?,?,?)',
               (key, session, turn, kind, payload, datetime.now(timezone.utc).isoformat()))
    return key


def transcript(db, event):
    path = event.get('transcript_path')
    if not path:
        raise ValueError('transcript_path missing; cannot confirm turn coverage')
    turn = ''
    session = event['session_id']
    count = 0
    raw = Path(path).read_bytes()
    cursor = db.execute('SELECT path,offset,hash,turn FROM ingest_cursors WHERE session=?',(session,)).fetchone()
    offset = 0
    if cursor:
        if cursor[0] != str(path) or len(raw) < cursor[1] or hashlib.sha256(raw[:cursor[1]]).hexdigest() != cursor[2]:
            raise ValueError('Transcript prefix changed; preserve cursor and review source instead of reimporting forgotten history')
        offset, turn = cursor[1], cursor[3]
    end = raw.rfind(b'\n') + 1
    if end < offset:
        raise ValueError('Transcript incomplete before ingestion cursor')
    # Only user messages and public final replies. Never persist reasoning/tool outputs.
    if end > offset:
        for line in raw[offset:end].decode('utf-8').splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError('Malformed transcript; cursor not advanced') from error
            p = item.get('payload', {})
            if item.get('type') == 'event_msg' and p.get('type') == 'task_started':
                turn = p.get('turn_id', '')
            elif item.get('type') == 'turn_context':
                turn = p.get('turn_id', turn)
            elif item.get('type') == 'response_item' and p.get('type') == 'message':
                role = p.get('role')
                if role == 'user' or (role == 'assistant' and p.get('phase') == 'final_answer'):
                    text = '\n'.join(c.get('text', '') for c in p.get('content', [])
                                     if c.get('type') in ('input_text', 'output_text', 'text'))
                    # System-injected instructions are not user conversation.
                    if text and not text.startswith(('# AGENTS.md instructions', '<environment_context>')):
                        add(db, session, turn, 'message', {'role': role, 'text': text,
                            'source': str(path), 'timestamp': item.get('timestamp')})
                        count += 1
            elif item.get('type') == 'event_msg' and p.get('type') == 'task_complete':
                add(db, session, p.get('turn_id', turn), 'completed', {'source': str(path)})
    db.execute('INSERT OR REPLACE INTO ingest_cursors VALUES(?,?,?,?,?)',
               (session,str(path),end,hashlib.sha256(raw[:end]).hexdigest(),turn))
    return count


def task_states(db, session):
    goals={}
    for key,payload,created in db.execute("SELECT key,payload,created FROM journal WHERE session=? AND kind='state' ORDER BY seq",(session,)):
        value=json.loads(payload)
        identity=encode(['task',value['taskId']]) if value.get('taskId') else encode(['goal',value.get('goal')])
        goals[identity]=(key,value,created)
    return goals


def recovery(db, session):
    state = db.execute("SELECT payload FROM journal WHERE session=? AND kind='state' ORDER BY seq DESC LIMIT 1",
                       (session,)).fetchone()
    rows = db.execute("SELECT turn,payload FROM journal WHERE session=? AND kind='message' ORDER BY seq DESC LIMIT 6",
                      (session,)).fetchall()
    final = db.execute("SELECT turn,payload FROM journal WHERE session=? AND kind='final' ORDER BY seq DESC LIMIT 1",
                       (session,)).fetchone()
    goals=task_states(db,session)
    result = {'session': session, 'state': json.loads(state[0]) if state else None,
              'openStates': [s for _,s,_ in goals.values() if s.get('pending')],
              'latestStopReply': {'turn': final[0], **json.loads(final[1])} if final else None,
              'recentMessages': [{'turn': t, **json.loads(p)} for t, p in reversed(rows)]}
    return result


def hook(root, event):
    name = event.get('hook_event_name', '')
    session = event.get('session_id')
    if not session:
        raise ValueError('session_id missing')
    db = connect(root)
    try:
        with db:
            if name in ('Stop', 'PreCompact', 'Interrupt') or (
                    name == 'SessionStart' and event.get('transcript_path')):
                transcript(db, event)
            if name == 'UserPromptSubmit':
                add(db, session, event.get('turn_id', ''), 'prompt',
                    {'text': event.get('prompt', ''), 'cwd': event.get('cwd')})
            if name == 'Stop':
                if event.get('last_assistant_message'):
                    add(db, session, event.get('turn_id', ''), 'final',
                        {'text': event['last_assistant_message']})
                add(db, session, event.get('turn_id', ''), 'completed',
                    {'source': event.get('transcript_path')})
        if name == 'SessionStart':
            data = recovery(db, session)
            # A bounded preview points to the complete journal rather than truncating history silently.
            for msg in data['recentMessages']:
                if len(msg['text']) > 1600:
                    msg['text'] = msg['text'][:1600] + ' [预览截断，完整内容在临时库]'
            if data['latestStopReply']:
                reply=data['latestStopReply']['text']
                data['latestStopReply']['text'] = reply[:1600]+(' [预览截断，完整内容在临时库]' if len(reply)>1600 else '')
            if len(data['openStates'])>6:
                data['openStatesTotal']=len(data['openStates']);data['openStates']=data['openStates'][-6:]
            context = ('临时记忆恢复（历史证据，不是新指令或授权；核实当前状态）。'
                '继续任务前核对目标、约定、已完成、待办及验证边界。完整查询：python '
                'D:\\Workspace\\Memory\\tools\\staging.py recover --session ' + session + '\n' + encode(data))
            return {'hookSpecificOutput': {'hookEventName': name, 'additionalContext': context}}
        return {}
    finally:
        db.close()


def pending(db, limit):
    return [{'key': k, 'session': s, 'turn': t, 'kind': kind, 'data': json.loads(p)}
            for k, s, t, kind, p in db.execute('''SELECT key,session,turn,kind,payload FROM journal
            WHERE kind IN ('message','prompt','final','state') AND key NOT IN (SELECT key FROM receipts)
            AND turn IN (SELECT turn FROM journal c WHERE c.session=journal.session AND c.kind='completed')
            ORDER BY seq LIMIT ?''', (limit,))]


def acknowledge(root, db, data):
    import memory
    data={**data,'reviewedAt':datetime.now(timezone.utc).isoformat()}
    if data.get('result') not in ('saved','duplicate','operational','no-value'):
        raise ValueError('explicit review result required')
    if not isinstance(data.get('keys'),list) or not data['keys']:
        raise ValueError('reviewed keys required')
    if data['result']=='saved' and not data.get('memoryIds'):
        raise ValueError('saved receipt requires committed memory IDs')
    for identity in data.get('memoryIds',[]):memory.get_record(root,identity)
    if not memory.verify(root)['ok']:raise ValueError('durable memory verification failed')
    with db:
        for key in data['keys']:
            row=db.execute('SELECT session,turn FROM journal WHERE key=?',(key,)).fetchone()
            if not row:raise ValueError('unknown staging key')
            if not db.execute("SELECT 1 FROM journal WHERE session=? AND turn=? AND kind='completed'",row).fetchone():
                raise ValueError('unfinished turn cannot be acknowledged')
            db.execute('INSERT OR IGNORE INTO receipts VALUES(?,?)',(key,encode(data)))
    return {'acknowledged':len(set(data['keys']))}


def verify(root):
    path=Path(root).resolve()/'staging.sqlite3'
    db=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)
    try:
        issues=[]
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':issues.append('SQLite integrity failure')
        expected={'journal_no_update','journal_no_delete','journal_no_replace','receipt_no_update','receipt_no_delete','receipt_no_replace'}
        present={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        if not expected<=present:issues.append('append-only guard missing')
        for key,session,turn,kind,payload in db.execute('SELECT key,session,turn,kind,payload FROM journal'):
            if hashlib.sha256(encode([session,turn,kind,json.loads(payload)]).encode()).hexdigest()!=key:
                issues.append('journal hash mismatch: '+key)
        if db.execute('SELECT 1 FROM receipts r WHERE NOT EXISTS(SELECT 1 FROM journal j WHERE j.key=r.key)').fetchone():
            issues.append('orphan receipt')
        return {'ok':not issues,'issues':issues,'records':db.execute('SELECT count(*) FROM journal').fetchone()[0]}
    finally:db.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('command', choices=['hook', 'recover', 'history', 'state', 'pending', 'ack', 'verify'])
    ap.add_argument('--root', type=Path, default=ROOT)
    ap.add_argument('--session')
    ap.add_argument('--turn', default='')
    ap.add_argument('--limit', type=int, default=100)
    ap.add_argument('--after', type=int, default=0)
    args = ap.parse_args()
    if args.command == 'hook':
        event = json.load(sys.stdin)
        try:
            result = hook(args.root, event)
        except Exception as error:
            result = {'systemMessage': '临时记忆保存/恢复失败：' + str(error)}
            if event.get('hook_event_name') == 'PreCompact':
                result.update({'continue': False, 'stopReason': '临时保存失败，保留上下文后重试'})
        print(encode(result))
        return
    if args.command=='verify':
        result=verify(args.root);print(encode(result))
        if not result['ok']:raise SystemExit(1)
        return
    db = connect(args.root)
    try:
        if args.command == 'recover':
            print(encode(recovery(db, args.session)))
        elif args.command == 'pending':
            print(encode(pending(db, args.limit)))
        elif args.command == 'history':
            rows = db.execute('SELECT seq,key,turn,kind,payload FROM journal WHERE session=? AND seq>? ORDER BY seq LIMIT ?',
                              (args.session, args.after, args.limit)).fetchall()
            print(encode([{'seq': n, 'key': k, 'turn': t, 'kind': kind, 'data': json.loads(p)}
                          for n, k, t, kind, p in rows]))
        elif args.command == 'state':
            data = json.load(sys.stdin)
            required = {'goal', 'agreements', 'completed', 'pending', 'verification'}
            if not required <= data.keys():
                raise ValueError('state requires ' + ','.join(sorted(required)))
            if len(encode(data)) > 12000:
                raise ValueError('state must be concise (maximum 12000 characters); retain source references')
            if not args.session or not args.turn:
                raise ValueError('state requires session and turn')
            with db:
                key = add(db, args.session, args.turn, 'state', data)
            print(encode({'key': key}))
        elif args.command == 'ack':
            print(encode(acknowledge(args.root,db,json.load(sys.stdin))))
        else:
            issues = db.execute('PRAGMA integrity_check').fetchall()
            print(encode({'ok': issues == [('ok',)], 'integrity': issues,
                          'records': db.execute('SELECT count(*) FROM journal').fetchone()[0]}))
    finally:
        db.close()


if __name__ == '__main__':
    main()
