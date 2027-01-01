"""Token-efficient review packets; coverage checks read locally, not into model context."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import staging
import incremental


def packets(db, limit=20):
    identities = db.execute('''SELECT session,turn,min(seq) FROM journal j
        WHERE kind IN ('message','prompt','final','state')
        AND NOT EXISTS(SELECT 1 FROM receipts r WHERE r.key=j.key)
        AND EXISTS(SELECT 1 FROM journal c WHERE c.session=j.session AND c.turn=j.turn AND c.kind='completed')
        GROUP BY session,turn ORDER BY min(seq) LIMIT ?''', (limit,)).fetchall()
    result = []
    for session, turn, _ in identities:
        rows = db.execute('SELECT key,kind,payload FROM journal WHERE session=? AND turn=? ORDER BY seq',
                          (session, turn)).fetchall()
        keys, users, replies, states, sources = [], [], [], [], []
        def unique(values, value):
            if value and value not in values:
                values.append(value)
        for key, kind, payload in rows:
            data = json.loads(payload)
            if kind in ('message', 'prompt', 'final', 'state'):
                keys.append(key)
            if kind == 'prompt' or (kind == 'message' and data.get('role') == 'user'):
                unique(users, data.get('text'))
            elif kind == 'final' or (kind == 'message' and data.get('role') == 'assistant'):
                unique(replies, data.get('text'))
            elif kind == 'state':
                unique(states, data)
            unique(sources, data.get('source'))
        result.append({'session': session, 'turn': turn, 'keys': keys, 'users': users,
                       'revision':incremental.prompt_hash(staging.encode(sorted(keys))),
                       'replies': replies, 'states': states, 'sources': sources,
                       'needsOriginal': not (turn and users and replies),
                       'reason': None if turn and users and replies else '轮次/用户原话/公开答复缺失'})
    return result


def coverage(db, session, expected_updated, known_ids, required_ids=()):
    rows = db.execute('SELECT turn,kind,payload FROM journal WHERE session=? ORDER BY seq', (session,)).fetchall()
    paths, texts, complete = [], {}, set()
    for turn, kind, payload in rows:
        data = json.loads(payload)
        if data.get('source'):
            paths.append(data['source'])
        if kind == 'completed':
            complete.add(turn)
        role = data.get('role') if kind == 'message' else ('user' if kind == 'prompt' else 'assistant' if kind == 'final' else None)
        if role:
            texts.setdefault((turn, role), set()).add(data.get('text', ''))
    if not paths:
        return {'covered': False, 'reasons': ['没有本地转录来源']}
    path = Path(paths[-1])
    reasons, turns, turn, latest = [], [], '', 0
    try:
        items = [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]
        cutoff = 0
        boundary_positions=[]
        for index, item in enumerate(items):
            p = item.get('payload', {})
            if item.get('type') == 'event_msg' and p.get('type') == 'task_started' and p.get('turn_id') in known_ids:
                boundary_positions.append(index)
        required_positions=[index for index,item in enumerate(items) if item.get('type')=='event_msg' and
                            item.get('payload',{}).get('type')=='task_started' and item['payload'].get('turn_id') in required_ids]
        if boundary_positions:
            cutoff=min([max(boundary_positions),*required_positions])
        if set(required_ids)-{items[i]['payload']['turn_id'] for i in required_positions}:
            reasons.append('未覆盖较早待处理轮次')
        for item in items[cutoff:]:
            p = item.get('payload', {})
            if item.get('timestamp'):
                latest = max(latest, datetime.fromisoformat(item['timestamp'].replace('Z', '+00:00')).timestamp())
            if item.get('type') == 'event_msg' and p.get('type') == 'task_started':
                turn = p.get('turn_id', '')
                if turn and turn not in turns:
                    turns.append(turn)
            elif item.get('type') == 'turn_context':
                turn = p.get('turn_id', turn)
            elif item.get('type') == 'response_item' and p.get('type') == 'message':
                if turn in known_ids and turn not in required_ids:
                    continue
                role = p.get('role')
                if role not in ('user', 'assistant'):
                    continue
                content = p.get('content', [])
                text = '\n'.join(c.get('text', '') for c in content if c.get('type') in ('input_text','output_text','text'))
                if role == 'user' and text.startswith(('# AGENTS.md instructions', '<environment_context>')):
                    continue
                if role == 'assistant' and p.get('phase') == 'commentary':
                    continue
                if role == 'assistant' and p.get('phase') != 'final_answer':
                    reasons.append('助手消息格式无法确认公开最终答复')
                if any(c.get('type') not in ('input_text','output_text','text') for c in content):
                    reasons.append('存在附件或非文本消息')
                if text and text not in texts.get((turn, role), set()):
                    reasons.append('临时库未覆盖转录消息')
    except (OSError, ValueError, TypeError) as error:
        return {'covered': False, 'reasons': ['本地转录不可验证: ' + str(error)]}
    if latest < expected_updated:
        reasons.append('本地转录时间未覆盖聊天列表更新时间')
    if known_ids and not set(known_ids).intersection(turns):
        reasons.append('缺少已处理turn边界')
    if not turns:
        reasons.append('未识别轮次序列')
    delta = []
    for turn in reversed(turns):
        if turn in known_ids and turn not in required_ids:
            delta.append({'id': turn, 'knownBoundary': True})
            continue
        if turn in complete and (not texts.get((turn, 'user')) or not texts.get((turn, 'assistant'))):
            reasons.append('已完成轮次缺少原话或答复')
        delta.append({'id': turn, 'status': 'completed' if turn in complete else 'inProgress'})
    return {'covered': not reasons, 'reasons': sorted(set(reasons)), 'turns': delta,
            'latestTranscriptAt': latest, 'source': str(path)}


def window(db, state, session, expected_updated):
    old=next((t for t in state['threads'] if t['source']=='codex' and t.get('host')=='local' and t['id']==session),{})
    pending_ids=[p['turnId'] for p in state.get('pendingCursors',[]) if p.get('source')=='codex' and
                 p.get('host')=='local' and p.get('threadId')==session and p.get('turnId')]
    unreviewed=[r[0] for r in db.execute("SELECT DISTINCT turn FROM journal j WHERE session=? AND kind IN ('message','prompt','final','state') AND NOT EXISTS(SELECT 1 FROM receipts r WHERE r.key=j.key)",(session,))]
    proof=coverage(db,session,expected_updated,old.get('latestCompletedTurnIds',[]),set(pending_ids+unreviewed))
    if not proof['covered']:return {'needsOriginal':True,'coverage':proof}
    turns=[]
    for item in proof['turns']:
        identity=item['id'];users=[];keys=[]
        for key,kind,payload in db.execute('SELECT key,kind,payload FROM journal WHERE session=? AND turn=? ORDER BY seq',(session,identity)):
            data=json.loads(payload)
            if kind=='prompt' or (kind=='message' and data.get('role')=='user'):
                if data.get('text') and data['text'] not in users:users.append(data['text'])
            if kind in ('message','prompt','final','state'):keys.append(key)
        turn={'id':identity,'status':item.get('status','completed'),
              'items':[{'type':'userMessage','content':[{'type':'text','text':text}]} for text in users]}
        if identity in unreviewed:turn['stagingRevision']=incremental.prompt_hash(staging.encode(sorted(keys)))
        turns.append(turn)
    return {'needsOriginal':False,'coverage':proof,'window':{'source':'codex','host':'local','id':session,
            'updatedAt':expected_updated,'complete':True,'atEnd':not bool(old.get('latestCompletedTurnIds')),'turns':turns}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('command', choices=['packets', 'coverage','window'])
    ap.add_argument('--root', type=Path, default=staging.ROOT)
    ap.add_argument('--limit', type=int, default=20)
    ap.add_argument('--session')
    ap.add_argument('--updated-at', type=float, default=0)
    args = ap.parse_args()
    db = staging.connect(args.root)
    try:
        if args.command == 'packets':
            result = packets(db, args.limit)
        else:
            _, state = incremental.latest_checkpoint(args.root)
            if args.command=='window':
                print(staging.encode(window(db,state,args.session,args.updated_at)));return
            old = next((t for t in state['threads'] if t['source']=='codex' and t.get('host')=='local' and t['id']==args.session), {})
            required=[p['turnId'] for p in state.get('pendingCursors',[]) if p.get('source')=='codex' and p.get('host')=='local' and p.get('threadId')==args.session and p.get('turnId')]
            result = coverage(db, args.session, args.updated_at, old.get('latestCompletedTurnIds', []),required)
        print(staging.encode(result))
    finally:
        db.close()


if __name__ == '__main__':
    main()
