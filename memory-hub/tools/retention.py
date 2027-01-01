"""Controlled forgetting. Content is immutable within a generation; replacement is audited."""
import argparse
from contextlib import closing
from datetime import datetime, timezone, timedelta
import json
import os
import re
from pathlib import Path
import sqlite3
import tempfile
import uuid
import memory
from store_lock import locked

DEFAULTS = {'version': 1, 'enabled': True, 'temporaryDays': 30, 'completedTaskDays': 90,
            'coolDays': 90, 'expireDays': 365, 'graceDays': 30,
            'softBytes': 500 * 1024**2, 'hardBytes': 1024**3,
            'backupRecent': 10, 'backupDays': 7, 'backupWeeks': 4, 'backupMonths': 3}


def now():
    return datetime.now(timezone.utc)


def date(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def policy(root):
    path = Path(root) / 'retention-policy.json'
    return {**DEFAULTS, **json.loads(path.read_text(encoding='utf-8'))} if path.exists() else {**DEFAULTS, 'enabled': False}


def meta(root):
    con = sqlite3.connect(Path(root) / 'retention.sqlite3')
    con.row_factory = sqlite3.Row
    con.executescript('''
    CREATE TABLE IF NOT EXISTS labels(id TEXT PRIMARY KEY,tier TEXT NOT NULL,task TEXT NOT NULL,hold INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS uses(id TEXT NOT NULL,source TEXT NOT NULL,event TEXT NOT NULL,at TEXT NOT NULL,PRIMARY KEY(id,source));
    CREATE TABLE IF NOT EXISTS candidates(kind TEXT NOT NULL,id TEXT NOT NULL,since TEXT NOT NULL,PRIMARY KEY(kind,id));
    CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,status TEXT NOT NULL,at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS audit(id TEXT PRIMARY KEY,at TEXT NOT NULL,report TEXT NOT NULL);
    ''')
    return con


def size(root):
    return sum(p.stat().st_size for p in Path(root).rglob('*') if p.is_file() and not p.is_symlink())


def check_capacity(root, assets=()):
    p = policy(root)
    if not p['enabled']:
        return
    total = size(root)
    addition = sum(Path(a).stat().st_size for a in assets)
    # Reserve the required next snapshot; rejection occurs before the record commits.
    reserve = (Path(root) / 'memory.sqlite3').stat().st_size if (Path(root) / 'memory.sqlite3').exists() else 0
    if total + addition + reserve >= p['hardBytes']:
        raise ValueError('Memory capacity limit: run retention maintenance; preserve pending source, do not silently discard')


def facts(con, item, clock, protected_sessions=None):
    label = con.execute('SELECT * FROM labels WHERE id=?', (item['id'],)).fetchone()
    tier = label['tier'] if label else ('core' if item['kind'] in ('decision', 'preference', 'correction') else 'stage')
    task = label['task'] if label else ('unknown' if item['kind'] == 'progress' and item['topic']!='定时记忆整理检查点' else 'none')
    use = con.execute('SELECT count(*),max(at) FROM uses WHERE id=?', (item['id'],)).fetchone()
    # Independent task sources, never retrieval displays or scheduler activity.
    reinforced = use[0] >= 3
    touched = max(date(item['created_at']), date(use[1]) if use[1] else date(item['created_at']))
    protected = tier == 'core' or reinforced or task in ('active', 'unknown') or bool(label and label['hold'])
    source_hold = bool(set(source_sessions(item)).intersection(protected_sessions)) if protected_sessions is not None else any(
        con.execute("SELECT 1 FROM sessions WHERE id=? AND status IN ('active','hold')",(sid,)).fetchone() for sid in source_sessions(item))
    protected = protected or source_hold
    return {'tier': tier, 'task': task, 'protected': protected, 'reinforced': reinforced,
            'hardProtection': task in ('active','unknown') or bool(label and label['hold']) or source_hold,
            'idleDays': (clock - touched).total_seconds() / 86400}


def source_sessions(item):
    if item.get('topic')=='定时记忆整理检查点':return []
    return re.findall(r'codex://thread/([a-zA-Z0-9-]+)', ' '.join(item.get('sources',[])))


def protected_sessions(root, con):
    statuses={r['id']:dict(r) for r in con.execute('SELECT * FROM sessions')}
    protected={sid for sid,s in statuses.items() if s['status'] in ('active','hold')}
    with memory.connect(root) as store:
        checkpoint=store.execute("SELECT payload FROM entries WHERE json_extract(payload,'$.topic')='定时记忆整理检查点' ORDER BY seq DESC LIMIT 1").fetchone()
        if checkpoint:
            state=json.loads(json.loads(checkpoint[0])['body'])
            protected.update(p.get('threadId',p.get('id')) for p in state.get('pendingCursors',[]) if p.get('threadId',p.get('id')))
    path=Path(root).resolve()/'staging.sqlite3'
    if path.exists():
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as stage:
            import staging
            for sid,latest in stage.execute("SELECT session,max(created) FROM journal WHERE kind IN ('prompt','message','state') GROUP BY session"):
                status=statuses.get(sid)
                if status and status['status']=='done' and latest>status['at']:
                    protected.add(sid)
            all_states=[]
            for (sid,) in stage.execute("SELECT DISTINCT session FROM journal WHERE kind='state'"):
                all_states.extend((sid,created,value) for _,value,created in staging.task_states(stage,sid).values())
            for sid,created,value in all_states:
                status=statuses.get(sid)
                done=status and status['status']=='done' and created<=status['at'] and sid not in protected
                if value.get('pending') and not done:protected.add(sid)
            for (sid,) in stage.execute("SELECT DISTINCT j.session FROM journal j WHERE j.kind IN ('prompt','message','state') AND NOT EXISTS(SELECT 1 FROM journal c WHERE c.session=j.session AND c.turn=j.turn AND c.kind='completed')"):
                protected.add(sid)
    return protected


def visible(root, item):
    return visibility_filter(root)(item)


def visibility_filter(root):
    """Load lifecycle metadata once per search, without writing or logging displays."""
    p=policy(root);path=Path(root).resolve()/'retention.sqlite3';clock=now()
    labels={};uses={};protected_sources=set()
    if not p['enabled']:return lambda item:True
    if path.exists():
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
            db.row_factory=sqlite3.Row
            labels={r['id']:dict(r) for r in db.execute('SELECT * FROM labels')}
            uses={r[0]:(r[1],r[2]) for r in db.execute('SELECT id,count(*),max(at) FROM uses GROUP BY id')}
            protected_sources=protected_sessions(root,db)
    def check(item):
        label=labels.get(item['id'],{})
        tier=label.get('tier','core' if item['kind'] in ('decision','preference','correction') else 'stage')
        task=label.get('task','unknown' if item['kind']=='progress' else 'none')
        count,last=uses.get(item['id'],(0,None))
        touched=max(date(item['created_at']),date(last) if last else date(item['created_at']))
        return tier=='core' or task in ('unknown','active') or label.get('hold') or count>=3 or bool(protected_sources.intersection(source_sessions(item))) or (clock-touched).days<p['coolDays']
    return check


def backup_keep(files, clock, p):
    files = sorted(files, key=lambda x: x.stat().st_mtime, reverse=True)
    keep = set(files[:p['backupRecent']])
    for suffix in ('.sqlite3','.staging'):
        latest=next((f for f in files if f.suffix==suffix),None)
        if latest:keep.add(latest)
    for days, key in [(p['backupDays'], lambda d:d.strftime('%Y-%m-%d')),
                      (p['backupWeeks']*7, lambda d:d.strftime('%G-%V')),
                      (p['backupMonths']*31, lambda d:d.strftime('%Y-%m'))]:
        seen = set()
        for f in files:
            stamp = datetime.fromtimestamp(f.stat().st_mtime, timezone.utc)
            if stamp > clock or (clock - stamp).days > days:
                keep.add(f) if stamp > clock else None
                continue
            bucket = key(stamp)
            if bucket not in seen:
                keep.add(f); seen.add(bucket)
    return keep


def plan(root, clock=None):
    root = Path(root).resolve(); clock = clock or now(); p = policy(root)
    with memory.connect(root) as db:
        entries = [memory.unpack(r) for r in db.execute('SELECT * FROM entries ORDER BY seq')]
    with closing(meta(root)) as con:
        protected_sources=protected_sessions(root,con)
        superseded = {x['supersedes'] for x in entries if x['supersedes']}
        drop, cold = [], []
        latest_cp = next((x['id'] for x in reversed(entries) if x['topic']=='定时记忆整理检查点'), None)
        for item in entries:
            f = facts(con, item, clock,protected_sources)
            # Superseded history may age out even if its original type was core.
            label = con.execute('SELECT hold,task FROM labels WHERE id=?', (item['id'],)).fetchone()
            obsolete = item['id'] in superseded and not f['hardProtection']
            eligible = item['id'] != latest_cp and (obsolete or not f['protected'])
            if eligible and f['idleDays'] >= p['coolDays']:
                cold.append(item['id'])
            age_limit = p['temporaryDays'] if f['tier']=='short' else p['completedTaskDays'] if f['task']=='done' or obsolete else p['expireDays']
            if eligible and f['idleDays'] >= age_limit:
                drop.append(item['id'])
        staging_keys = []
        stage = root / 'staging.sqlite3'
        if stage.exists():
            with closing(sqlite3.connect(stage)) as db:
                import staging
                task_maps={sid:staging.task_states(db,sid) for (sid,) in db.execute('SELECT DISTINCT session FROM journal')}
                latest_states = dict(db.execute("SELECT session,max(seq) FROM journal WHERE kind='state' GROUP BY session"))
                for seq,k,s,t,kind,created in db.execute('SELECT seq,key,session,turn,kind,created FROM journal'):
                    status = con.execute('SELECT status,at FROM sessions WHERE id=?',(s,)).fetchone()
                    if status and status['status']=='hold':
                        continue
                    newer_activity = db.execute("SELECT 1 FROM journal WHERE session=? AND kind IN ('prompt','state','message') AND created>? LIMIT 1",
                                                (s,status['at'])).fetchone() if status else None
                    done = bool(status and status['status']=='done' and not newer_activity)
                    open_task = False
                    for (payload,) in db.execute("SELECT payload FROM journal WHERE session=? AND turn=? AND kind='state'",(s,t)):
                        value=json.loads(payload)
                        identity=staging.encode(['task',value['taskId']]) if value.get('taskId') else staging.encode(['goal',value.get('goal')])
                        current=task_maps[s].get(identity)
                        if current and current[1].get('pending'):open_task=True
                    if open_task and not done:
                        continue
                    acked = db.execute('SELECT 1 FROM receipts WHERE key=?',(k,)).fetchone()
                    completed = db.execute("SELECT 1 FROM journal WHERE session=? AND turn=? AND kind='completed'",(s,t)).fetchone()
                    if kind=='state' and latest_states.get(s)==seq:
                        if not done or (clock-date(status['at'])).days < p['completedTaskDays']:
                            continue
                    if kind=='state':
                        state=json.loads(db.execute('SELECT payload FROM journal WHERE key=?',(k,)).fetchone()[0])
                        identity=staging.encode(['task',state['taskId']]) if state.get('taskId') else staging.encode(['goal',state.get('goal')])
                        if task_maps[s].get(identity,(None,{},None))[1].get('pending') and not done:
                            continue
                    unresolved = db.execute("SELECT 1 FROM journal j WHERE session=? AND turn=? AND kind IN ('message','prompt','final','state') AND key NOT IN (SELECT key FROM receipts)",(s,t)).fetchone()
                    if unresolved:
                        continue
                    if kind=='completed':
                        acked = not unresolved
                    if completed and acked:
                        staging_keys.append(k)
        files = [x for x in (root/'Backups').iterdir() if x.suffix in ('.sqlite3','.staging') and x.is_file() and not x.is_symlink()]
        keep = backup_keep(files, clock, p)
        backups = [str(f.relative_to(root)) for f in files if f not in keep]
        config_groups={}
        for f in (root/'ConfigBackups').rglob('*'):
            if f.is_file() and not f.is_symlink():config_groups.setdefault(f.name,[]).append(f)
        for group in config_groups.values():
            config_keep=backup_keep(group,clock,{**p,'backupRecent':3})
            backups.extend(str(f.relative_to(root)) for f in group if f not in config_keep)
        refs = {a['path'] for e in entries if e['id'] not in drop for a in e['assets']}
        # A retained rollback snapshot must retain its assets too.
        for f in keep:
            try:
                with closing(sqlite3.connect(f.as_uri()+'?mode=ro',uri=True)) as db:
                    if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':
                        raise ValueError('Backup integrity failure')
                    if f.suffix=='.staging':
                        continue
                    for (payload,) in db.execute('SELECT payload FROM entries'):
                        refs.update(a['path'] for a in json.loads(payload)['assets'])
            except (OSError,sqlite3.Error,ValueError):
                raise ValueError('Cannot validate retained backup: '+str(f))
        assets = [str(f.relative_to(root)) for f in (root/'Assets').rglob('*')
                  if f.is_file() and not f.is_symlink() and f.relative_to(root).as_posix() not in refs]
    return {'at':clock.isoformat(),'cold':cold,'entries':drop,'staging':staging_keys,'backups':backups,
            'assets':assets,'bytes':size(root),'softLimit':p['softBytes'],'hardLimit':p['hardBytes']}


def eligible(con, kind, ids, clock, days):
    ids = set(ids)
    for row in con.execute('SELECT id FROM candidates WHERE kind=?',(kind,)).fetchall():
        if row[0] not in ids:
            con.execute('DELETE FROM candidates WHERE kind=? AND id=?',(kind,row[0]))
    approved = []
    for identity in sorted(ids):
        con.execute('INSERT OR IGNORE INTO candidates VALUES(?,?,?)',(kind,identity,clock.isoformat()))
        since = con.execute('SELECT since FROM candidates WHERE kind=? AND id=?',(kind,identity)).fetchone()[0]
        if (clock-date(since)).days >= days:
            approved.append(identity)
    return approved


def rebuild(root, ids):
    """Create a verified generation, preserving retained payloads byte-for-byte."""
    before = memory.verify(root)
    if not before['ok']:
        raise ValueError('Generation verification failed before compaction')
    backup = memory.snapshot(root, 'pre-retention-'+uuid.uuid4().hex)
    with tempfile.TemporaryDirectory(prefix='memory-generation-',dir=root) as tmp:
        temp = Path(tmp); memory.initialize(temp)
        with memory.connect(root) as src, memory.connect(temp,True) as dest:
            rows = src.execute('SELECT * FROM entries ORDER BY seq').fetchall()
            kept = {r['id'] for r in rows if r['id'] not in ids}
            hashes = {r['id']:r['hash'] for r in rows}
            if src.execute("SELECT 1 FROM sqlite_master WHERE name='retired_links'").fetchone():
                hashes.update(dict(src.execute('SELECT id,hash FROM retired_links')))
            previous = '0'*64
            for r in rows:
                if r['id'] not in kept:
                    continue
                payload = json.loads(r['payload'])
                parent = payload['supersedes']
                if parent and parent not in kept:
                    dest.execute('INSERT OR IGNORE INTO retired_links VALUES(?,?)',(parent,hashes[parent]))
                sha = memory.digest({'prev_hash':previous,'payload':payload})
                dest.execute('INSERT INTO entries(id,payload,supersedes,prev_hash,hash) VALUES(?,?,?,?,?)',
                             (r['id'],r['payload'],parent,previous,sha))
                seq = dest.execute('SELECT seq FROM entries WHERE id=?',(r['id'],)).fetchone()[0]
                text = ' '.join([payload['topic'],payload['body'],*payload['tags'],*payload['projects']])
                dest.execute('INSERT INTO search_index(rowid,terms) VALUES(?,?)',(seq,' '.join(memory.tokens(text))))
                previous=sha
            dest.execute('INSERT INTO generation VALUES(?)',(memory.canonical({'created':now().isoformat(),
                'previousHead':before['head_hash'],'previousEntries':before['entries'],'removed':len(ids),
                'rollback':Path(backup).name}),))
        # Verify with the actual asset directory; no attachment is copied.
        with memory.connect(temp) as con:
            for row in con.execute('SELECT payload FROM entries'):
                for asset in json.loads(row[0])['assets']:
                    original=root/asset['path']; target=temp/asset['path'];target.parent.mkdir(parents=True,exist_ok=True)
                    os.link(original,target)
        if not memory.verify(temp)['ok']:
            raise ValueError('Replacement generation failed verification; original untouched')
        os.replace(temp/'memory.sqlite3',root/'memory.sqlite3')
    return backup


def prune_staging(root, keys):
    import staging
    db=staging.connect(root)
    try:
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':
            raise ValueError('Staging integrity failure')
        # Older installations had no ingest cursor. Establish it before any purge,
        # otherwise the next Stop would reimport an entire forgotten transcript.
        sessions=set()
        for key in keys:
            row=db.execute('SELECT session FROM journal WHERE key=?',(key,)).fetchone()
            if row:sessions.add(row[0])
        with db:
            for session in sessions:
                if db.execute('SELECT 1 FROM ingest_cursors WHERE session=?',(session,)).fetchone():continue
                sources=[json.loads(r[0]).get('source') for r in db.execute('SELECT payload FROM journal WHERE session=? ORDER BY seq DESC',(session,))]
                source=next((s for s in sources if s),None)
                if not source:raise ValueError('No source cursor: preserve staging records')
                staging.transcript(db,{'session_id':session,'transcript_path':source})
        backup=Path(root)/'Backups'/('pre-staging-'+uuid.uuid4().hex+'.staging')
        with closing(sqlite3.connect(backup)) as target:
            db.backup(target)
            if target.execute('PRAGMA integrity_check').fetchone()[0]!='ok':
                raise ValueError('Staging backup integrity failure')
        with db:
            # The explicit maintenance exception; normal writer guards remain intact afterwards.
            db.execute('BEGIN IMMEDIATE')
            for name in ('journal_no_delete','receipt_no_delete'):
                db.execute('DROP TRIGGER '+name)
            for key in keys:
                db.execute('DELETE FROM receipts WHERE key=?',(key,))
                db.execute('DELETE FROM journal WHERE key=?',(key,))
            db.execute("CREATE TRIGGER journal_no_delete BEFORE DELETE ON journal BEGIN SELECT RAISE(ABORT,'append only'); END")
            db.execute("CREATE TRIGGER receipt_no_delete BEFORE DELETE ON receipts BEGIN SELECT RAISE(ABORT,'append only'); END")
        db.execute('PRAGMA wal_checkpoint(TRUNCATE)');db.execute('VACUUM')
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':
            raise ValueError('Staging integrity failure after prune')
    finally:
        db.close()


def run(root, clock=None):
    root=Path(root).resolve();clock=clock or now();p=policy(root)
    if not p['enabled']:
        raise ValueError('Retention not enabled')
    with locked(root):
        if not memory.verify(root)['ok']:
            raise ValueError('Store integrity failure: cleanup refused')
        if (root/'staging.sqlite3').exists():
            import staging
            if not staging.verify(root)['ok']:raise ValueError('Staging verification failed: cleanup refused')
        report=plan(root,clock)
        with closing(meta(root)) as con:
            with con:
                # Backups already have bucket retention. Other physical deletion has a grace period.
                entries=eligible(con,'entry',report['entries'],clock,p['graceDays'])
                stages=eligible(con,'staging',report['staging'],clock,p['temporaryDays'])
                assets=eligible(con,'asset',report['assets'],clock,p['graceDays'])
                rollback=rebuild(root,set(entries)) if entries else None
                if stages:prune_staging(root,stages)
                safe_assets=set(plan(root,clock)['assets']) if assets else set()
                removed=[]
                for relative in report['backups']+[a for a in assets if a in safe_assets]:
                    target=(root/relative).resolve()
                    if not target.is_relative_to(root) or not target.is_file() or (root/relative).is_symlink():
                        raise ValueError('Unsafe retention target')
                    target.unlink();removed.append(relative)
                # Prune candidate metadata after successful physical deletion.
                for kind,ids in [('entry',entries),('staging',stages),('asset',assets)]:
                    con.executemany('DELETE FROM candidates WHERE kind=? AND id=?',[(kind,x) for x in ids])
                for identity in entries:
                    con.execute('DELETE FROM labels WHERE id=?',(identity,));con.execute('DELETE FROM uses WHERE id=?',(identity,))
                con.execute('DELETE FROM uses WHERE at<?',((clock-timedelta(days=400)).isoformat(),))
                con.execute('DELETE FROM audit WHERE at<?',((clock-timedelta(days=120)).isoformat(),))
                result={'at':clock.isoformat(),'entriesRemoved':len(entries),'stagingRemoved':len(stages),
                        'filesRemoved':removed,'rollback':rollback,'bytesBefore':report['bytes'],'bytesAfter':size(root),
                        'cold':len(report['cold']),'pendingEntryDeletion':len(report['entries'])-len(entries)}
                con.execute('INSERT INTO audit VALUES(?,?,?)',(uuid.uuid4().hex,clock.isoformat(),memory.canonical(result)))
            con.execute('VACUUM')
        if not memory.verify(root)['ok']:
            raise ValueError('Post-maintenance verify failed; use rollback snapshot')
        if (root/'staging.sqlite3').exists() and not staging.verify(root)['ok']:
            raise ValueError('Post-maintenance staging verification failed')
        result['capacityWarning']='hard' if result['bytesAfter']>=p['hardBytes'] else 'soft' if result['bytesAfter']>=p['softBytes'] else None
        return result


def main():
    ap=argparse.ArgumentParser(description='重要结论索引的受控遗忘维护')
    ap.add_argument('command',choices=['plan','run','classify','reinforce','session'])
    ap.add_argument('--root',type=Path,default=memory.ROOT)
    ap.add_argument('--id');ap.add_argument('--tier',choices=['core','stage','short'])
    ap.add_argument('--task',choices=['none','unknown','active','done'])
    ap.add_argument('--hold',action=argparse.BooleanOptionalAction,default=None)
    ap.add_argument('--source');ap.add_argument('--event',choices=['user_mention','used'])
    ap.add_argument('--status',choices=['active','done','hold'])
    args=ap.parse_args();root=args.root.resolve()
    with locked(root):
        if args.command in ('plan','run'):
            result=plan(root) if args.command=='plan' else run(root)
        else:
            with closing(meta(root)) as con:
                with con:
                    if args.command=='classify':
                        item=memory.get_record(root,args.id)
                        if not args.tier:raise ValueError('tier required')
                        old=con.execute('SELECT task,hold FROM labels WHERE id=?',(args.id,)).fetchone()
                        task=args.task if args.task is not None else old['task'] if old else 'unknown' if item['kind']=='progress' else 'none'
                        hold=args.hold if args.hold is not None else old['hold'] if old else False
                        con.execute('INSERT OR REPLACE INTO labels VALUES(?,?,?,?)',(args.id,args.tier,task,int(hold)))
                        con.execute("DELETE FROM candidates WHERE kind='entry' AND id=?",(args.id,))
                    elif args.command=='session':
                        if not args.id or not args.status:raise ValueError('id and status required')
                        old=con.execute('SELECT status FROM sessions WHERE id=?',(args.id,)).fetchone()
                        if not old or old['status']!=args.status:
                            con.execute('INSERT OR REPLACE INTO sessions VALUES(?,?,?)',(args.id,args.status,now().isoformat()))
                    else:
                        memory.get_record(root,args.id)
                        if not args.source or not args.source.startswith('codex://thread/') or not args.event:
                            raise ValueError('Actual user-task source and event required; scheduler/display is not use')
                        match=re.search(r'^codex://thread/([^;\s]+);turn=([^;\s]+)',args.source)
                        if not match:raise ValueError('Use canonical codex://thread/<id>;turn=<task-source-turn>')
                        source='codex://thread/'+match[1]+';turn='+match[2]
                        con.execute('INSERT OR IGNORE INTO uses VALUES(?,?,?,?)',(args.id,source,args.event,now().isoformat()))
                        con.execute("DELETE FROM candidates WHERE kind='entry' AND id=?",(args.id,))
                result={'ok':True,'id':args.id}
    print(json.dumps(result,ensure_ascii=False,indent=2))


if __name__=='__main__':
    main()
